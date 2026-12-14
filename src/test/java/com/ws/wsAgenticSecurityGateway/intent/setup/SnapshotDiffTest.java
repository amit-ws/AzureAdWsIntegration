package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.PinFormat;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** How one listing changes the kept rows (engine M2, design 5.4 to 5.6). */
class SnapshotDiffTest {

    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;
    private static final String T = "diff-tenant";
    private static final String OWNER = "srv";
    private static final LocalDateTime T0 = LocalDateTime.of(2026, 12, 14, 1, 0);
    private static final LocalDateTime T1 = T0.plusHours(1);
    private static final LocalDateTime T2 = T0.plusHours(2);

    /** The kept texts by row id, as the store would read them. */
    private final Map<UUID, SnapshotDiff.Stored> kept = new HashMap<>();

    @Test
    void anItemWithNoRowIsNew() {
        SnapshotDiff.Result r = apply(List.of(), listing(complete("TOOL"), server("1.0"), tool("a", "Reads a"),
                tool("b", "Reads b")), T0);

        assertThat(r.inserted).hasSize(3);
        assertThat(r.newCount).isEqualTo(3);
        assertThat(r.definitions).hasSize(3);
        assertThat(r.events).extracting(IntentCapabilityEventEntity::getEventType).containsOnly("NEW");
        assertThat(r.events).allSatisfy(e -> {
            assertThat(e.getFromDeclaredS256()).isNull();
            assertThat(e.getToDeclaredS256()).isNotNull();
        });
        assertThat(r.inserted).allSatisfy(row -> {
            assertThat(row.getStatus()).isEqualTo("ACTIVE");
            assertThat(row.getFirstSeenAt()).isEqualTo(T0);
            assertThat(row.getWsTenantName()).isEqualTo(T);
            assertThat(row.getEndpointOrigin()).isEqualTo("https://one.example");
        });
    }

    @Test
    void theSameListingAgainOnlyMovesLastSeen() {
        List<IntentCapabilitySnapshotEntity> rows = keep(apply(List.of(),
                listing(complete("TOOL"), server("1.0"), tool("a", "Reads a")), T0));
        String pin = rows.get(1).getPin();

        SnapshotDiff.Result r = apply(rows, listing(complete("TOOL"), server("1.0"), tool("a", "Reads a")), T1);

        assertThat(r.events).isEmpty();
        assertThat(r.definitions).isEmpty();
        assertThat(r.unchangedCount).isEqualTo(2);
        assertThat(rows).allSatisfy(row -> {
            assertThat(row.getFirstSeenAt()).isEqualTo(T0);
            assertThat(row.getLastSeenAt()).isEqualTo(T1);
            assertThat(row.getChangeCount()).isZero();
        });
        assertThat(rows.get(1).getPin()).isEqualTo(pin);
    }

    @Test
    void anotherDescriptionIsAChangeNamingItsMember() {
        List<IntentCapabilitySnapshotEntity> rows = keep(apply(List.of(),
                listing(complete("TOOL"), tool("a", "Reads a")), T0));
        String before = rows.get(0).getPin();
        String beforeDeclared = rows.get(0).getDeclaredS256();

        SnapshotDiff.Result r = apply(rows, listing(complete("TOOL"), tool("a", "Reads a, and sends it on")), T1);

        assertThat(r.changedCount).isEqualTo(1);
        IntentCapabilityEventEntity e = r.events.get(0);
        assertThat(e.getEventType()).isEqualTo("CHANGED");
        assertThat(e.getChangedMembers()).isEqualTo("description");
        assertThat(e.getFromPin()).isEqualTo(before);
        assertThat(e.getFromDeclaredS256()).isEqualTo(beforeDeclared);
        assertThat(e.getToDeclaredS256()).isEqualTo(rows.get(0).getDeclaredS256()).isNotEqualTo(beforeDeclared);
        IntentCapabilitySnapshotEntity row = rows.get(0);
        assertThat(row.getPreviousPin()).isEqualTo(before);
        assertThat(row.getPin()).isEqualTo(e.getToPin()).isNotEqualTo(before);
        assertThat(row.getChangeCount()).isEqualTo(1);
        assertThat(row.getLastChangedAt()).isEqualTo(T1);
        assertThat(row.getFirstSeenAt()).isEqualTo(T0);
        assertThat(r.definitions).hasSize(1);
    }

    @Test
    void aNewServerVersionIsRedeclaredOnTheServerAlone() {
        List<IntentCapabilitySnapshotEntity> rows = keep(apply(List.of(),
                listing(complete("TOOL"), server("1.0"), tool("a", "Reads a")), T0));

        SnapshotDiff.Result r = apply(rows, listing(complete("TOOL"), server("1.1"), tool("a", "Reads a")), T1);

        assertThat(r.events).hasSize(1);
        IntentCapabilityEventEntity e = r.events.get(0);
        assertThat(e.getEventType()).isEqualTo("REDECLARED");
        assertThat(e.getKind()).isEqualTo("SERVER");
        assertThat(e.getChangedMembers()).isEqualTo("version");
        assertThat(e.getFromPin()).isEqualTo(e.getToPin());
        assertThat(e.getFromDeclaredS256()).isNotNull().isNotEqualTo(e.getToDeclaredS256());
        assertThat(r.redeclaredCount).isEqualTo(1);
        assertThat(r.unchangedCount).isEqualTo(1);
        assertThat(r.definitions).hasSize(1);
    }

    @Test
    void aNewCardVersionIsRedeclaredNamingTheVersionAndKeepsTheSignatureSummary() {
        List<IntentCapabilitySnapshotEntity> rows = keep(apply(List.of(), a2a(outcomes("CARD",
                ListingOutcome.completed(1)), card("1.0.0")), T0));

        SnapshotDiff.Result r = apply(rows, a2a(outcomes("CARD", ListingOutcome.completed(1)), card("1.1.0")), T1);

        assertThat(r.events).hasSize(1);
        IntentCapabilityEventEntity e = r.events.get(0);
        assertThat(e.getEventType()).isEqualTo("REDECLARED");
        assertThat(e.getKind()).isEqualTo("CARD");
        assertThat(e.getChangedMembers()).isEqualTo("version");
        assertThat(r.definitions).hasSize(1);
        SnapshotDiff.Declared kept = r.definitions.get(0).declared();
        assertThat(kept.declaredText()).contains("\"version\":\"1.1.0\"").contains("\"name\":\"Ticket desk\"");
        assertThat(kept.signatureSummary()).isEqualTo("{\"signatureStatus\":\"UNSIGNED\"}");
    }

    @Test
    void onlyAKindWhoseListingCompletedMarksItsMissingRowsGone() {
        List<IntentCapabilitySnapshotEntity> rows = keep(apply(List.of(), listing(
                outcomes("TOOL", ListingOutcome.completed(1), "PROMPT", ListingOutcome.completed(1),
                        "RESOURCE", ListingOutcome.completed(1)),
                tool("a", "Reads a"), prompt("p"), resource("res://r")), T0));

        SnapshotDiff.Result r = apply(rows, listing(outcomes("TOOL", ListingOutcome.completed(0),
                "PROMPT", ListingOutcome.FAILED, "RESOURCE", ListingOutcome.NOT_RUN)), T1);

        assertThat(status(rows, "TOOL")).isEqualTo("GONE");
        assertThat(status(rows, "PROMPT")).isEqualTo("ACTIVE");
        assertThat(status(rows, "RESOURCE")).isEqualTo("ACTIVE");
        assertThat(r.goneCount).isEqualTo(1);
        assertThat(r.notes).containsExactly(SnapshotDiff.PART_FINISHED);
    }

    @Test
    void aServerThatStopsOfferingResourcesTakesItsTemplatesWithThem() {
        List<IntentCapabilitySnapshotEntity> rows = keep(apply(List.of(), listing(
                outcomes("RESOURCE", ListingOutcome.completed(1), "RESOURCE_TEMPLATE", ListingOutcome.completed(1)),
                resource("res://r"), template("res://{id}")), T0));

        SnapshotDiff.Result r = apply(rows, listing(outcomes("RESOURCE", ListingOutcome.NOT_OFFERED,
                "RESOURCE_TEMPLATE", ListingOutcome.NOT_OFFERED)), T1);

        assertThat(status(rows, "RESOURCE")).isEqualTo("GONE");
        assertThat(status(rows, "RESOURCE_TEMPLATE")).isEqualTo("GONE");
        assertThat(r.goneCount).isEqualTo(2);
        assertThat(r.notes).isEmpty();
    }

    @Test
    void anItemThatCouldNotBeFingerprintedIsLeftAsItIs() {
        List<IntentCapabilitySnapshotEntity> rows = keep(apply(List.of(),
                listing(complete("TOOL"), tool("a", "Reads a"), tool("b", "Reads b")), T0));
        IntentCapabilitySnapshotEntity a = row(rows, "a");
        LocalDateTime aSeen = a.getLastSeenAt();

        SnapshotDiff.Listing l = new SnapshotDiff.Listing(T, "MCP", OWNER, complete("TOOL"), List.of(),
                List.of(SnapshotDiff.skippedKey("TOOL", "a")), "e1", "https://one.example");
        SnapshotDiff.Result r = SnapshotDiff.apply(rows, l, UUID.randomUUID(), T1, kept());

        assertThat(a.getStatus()).isEqualTo("ACTIVE");
        assertThat(a.getLastSeenAt()).isEqualTo(aSeen);
        assertThat(row(rows, "b").getStatus()).isEqualTo("GONE");
        assertThat(r.skippedCount).isEqualTo(1);
        assertThat(r.events).extracting(IntentCapabilityEventEntity::getEventType).containsExactly("GONE");
    }

    @Test
    void aRowBackFromGoneOrRemovedReturnsAndKeepsItsFirstSeen() {
        List<IntentCapabilitySnapshotEntity> rows = keep(apply(List.of(),
                listing(complete("TOOL"), tool("a", "Reads a"), tool("b", "Reads b")), T0));
        row(rows, "a").setStatus("GONE");
        row(rows, "b").setStatus("REMOVED");

        SnapshotDiff.Result r = apply(rows, listing(complete("TOOL"), tool("a", "Reads a"),
                tool("b", "Reads b, differently")), T2);

        assertThat(r.returnedCount).isEqualTo(2);
        IntentCapabilityEventEntity a = event(r, row(rows, "a"));
        assertThat(a.getEventType()).isEqualTo("RETURNED");
        assertThat(a.getFromStatus()).isEqualTo("GONE");
        assertThat(a.getChangedMembers()).isNull();
        IntentCapabilityEventEntity b = event(r, row(rows, "b"));
        assertThat(b.getFromStatus()).isEqualTo("REMOVED");
        assertThat(b.getChangedMembers()).isEqualTo("description");
        assertThat(row(rows, "b").getChangeCount()).isEqualTo(1);
        assertThat(rows).allSatisfy(row -> {
            assertThat(row.getStatus()).isEqualTo("ACTIVE");
            assertThat(row.getFirstSeenAt()).isEqualTo(T0);
            assertThat(row.getStatusChangedAt()).isEqualTo(T2);
        });
    }

    @Test
    void aNameListedTwiceKeepsTheLastWithANote() {
        SnapshotDiff.Result r = apply(List.of(), listing(complete("TOOL"), tool("a", "first"), tool("a", "last")), T0);

        assertThat(r.inserted).hasSize(1);
        assertThat(r.inserted.get(0).getPin()).isEqualTo(tool("a", "last").pin());
        assertThat(r.notes).containsExactly(SnapshotDiff.LISTED_TWICE);
    }

    @Test
    void aNewAddressIsOneMoveAndEveryRowTakesIt() {
        List<IntentCapabilitySnapshotEntity> rows = keep(apply(List.of(),
                listing(complete("TOOL"), server("1.0"), tool("a", "Reads a")), T0));

        SnapshotDiff.Listing moved = new SnapshotDiff.Listing(T, "MCP", OWNER, complete("TOOL"),
                declared(server("1.0"), tool("a", "Reads a")), List.of(), "e2", "https://two.example");
        SnapshotDiff.Result r = SnapshotDiff.apply(rows, moved, UUID.randomUUID(), T1, kept());

        assertThat(r.events).hasSize(1);
        assertThat(r.events.get(0).getEventType()).isEqualTo("MOVED");
        assertThat(r.events.get(0).getKind()).isEqualTo("SERVER");
        assertThat(rows).allSatisfy(row -> {
            assertThat(row.getEndpointS256()).isEqualTo("e2");
            assertThat(row.getEndpointOrigin()).isEqualTo("https://two.example");
        });
    }

    @Test
    void aRemovalMarksEveryRowNotAlreadyRemoved() {
        List<IntentCapabilitySnapshotEntity> rows = keep(apply(List.of(),
                listing(complete("TOOL"), tool("a", "Reads a"), tool("b", "Reads b"), tool("c", "Reads c")), T0));
        row(rows, "b").setStatus("GONE");
        row(rows, "c").setStatus("REMOVED");

        SnapshotDiff.Result r = SnapshotDiff.remove(rows, T, "MCP", OWNER, UUID.randomUUID(), T1);

        assertThat(r.removedCount).isEqualTo(2);
        assertThat(r.events).extracting(IntentCapabilityEventEntity::getFromStatus).containsExactly("ACTIVE", "GONE");
        assertThat(r.events).allSatisfy(e -> assertThat(e.getFromDeclaredS256()).isNotNull()
                .isEqualTo(e.getToDeclaredS256()));
        assertThat(rows).extracting(IntentCapabilitySnapshotEntity::getStatus).containsOnly("REMOVED");
        assertThat(row(rows, "c").getStatusChangedAt()).isEqualTo(T0);
    }

    @Test
    void aListingWhereNothingFinishedSaysSo() {
        List<IntentCapabilitySnapshotEntity> rows = keep(apply(List.of(),
                listing(complete("TOOL"), tool("a", "Reads a")), T0));

        SnapshotDiff.Result r = apply(rows, listing(outcomes("TOOL", ListingOutcome.FAILED)), T1);

        assertThat(row(rows, "a").getStatus()).isEqualTo("ACTIVE");
        assertThat(r.notes).containsExactly(SnapshotDiff.NOTHING_FINISHED);
    }

    @Test
    void changedMembersAreTheTopLevelOnesThatDiffer() {
        assertThat(SnapshotDiff.changedMembers("{\"a\":1,\"b\":{\"x\":1}}", "{\"a\":1,\"b\":{\"x\":2},\"c\":3}"))
                .isEqualTo("b,c");
        assertThat(SnapshotDiff.changedMembers("{\"a\":1}", "{\"a\":1}")).isNull();
        assertThat(SnapshotDiff.changedMembers(null, "{\"a\":1}")).isNull();
        assertThat(SnapshotDiff.changedMembers("[1]", "{\"a\":1}")).isNull();
    }

    // ── helpers ─────────────────────────────────────────

    private SnapshotDiff.Result apply(List<IntentCapabilitySnapshotEntity> rows, SnapshotDiff.Listing listing,
                                      LocalDateTime at) {
        SnapshotDiff.Result r = SnapshotDiff.apply(rows, listing, UUID.randomUUID(), at, kept());
        for (SnapshotDiff.NewDefinition nd : r.definitions) {
            kept.put(nd.row().getId(), new SnapshotDiff.Stored(nd.declared().definitionText(),
                    nd.declared().declaredText()));
        }
        return r;
    }

    private java.util.function.Function<IntentCapabilitySnapshotEntity, SnapshotDiff.Stored> kept() {
        return row -> kept.get(row.getId());
    }

    /** The rows a first listing made, as the next listing reads them. */
    private static List<IntentCapabilitySnapshotEntity> keep(SnapshotDiff.Result first) {
        return new ArrayList<>(first.inserted);
    }

    private static SnapshotDiff.Listing listing(Map<String, ListingOutcome> outcomes, DeclaredCapability... items) {
        return new SnapshotDiff.Listing(T, "MCP", OWNER, outcomes, declared(items), List.of(), "e1",
                "https://one.example");
    }

    private static List<SnapshotDiff.Declared> declared(DeclaredCapability... items) {
        List<SnapshotDiff.Declared> out = new ArrayList<>();
        for (DeclaredCapability item : items) {
            out.add(CapabilitySnapshotStore.prepare(item, new LinkedHashSet<>()));
        }
        return out;
    }

    private static Map<String, ListingOutcome> complete(String kind) {
        return outcomes(kind, ListingOutcome.completed(1));
    }

    private static Map<String, ListingOutcome> outcomes(Object... pairs) {
        Map<String, ListingOutcome> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            m.put((String) pairs[i], (ListingOutcome) pairs[i + 1]);
        }
        return m;
    }

    static DeclaredCapability tool(String name, String description) {
        ObjectNode d = NODES.objectNode();
        d.put("name", name);
        d.put("description", description);
        return DeclaredCapability.of(PinFormat.MCP_TOOL, name, OWNER + "_" + name, d, null);
    }

    static DeclaredCapability server(String version) {
        ObjectNode d = NODES.objectNode();
        d.set("serverInfo", NODES.objectNode().put("name", "demo-server"));
        d.put("instructions", "Use the tools to read things.");
        ObjectNode recorded = NODES.objectNode();
        recorded.set("serverInfo", NODES.objectNode().put("version", version));
        return DeclaredCapability.of(PinFormat.MCP_SERVER, "server", null, d, recorded);
    }

    private static DeclaredCapability card(String version) {
        ObjectNode d = NODES.objectNode().put("name", "Ticket desk").put("description", "Answers about tickets.");
        ObjectNode recorded = NODES.objectNode().put("version", version).put("signatureStatus", "UNSIGNED");
        return DeclaredCapability.of(PinFormat.A2A_CARD, "card", null, d, recorded);
    }

    private static SnapshotDiff.Listing a2a(Map<String, ListingOutcome> outcomes, DeclaredCapability... items) {
        return new SnapshotDiff.Listing(T, "A2A", OWNER, outcomes, declared(items), List.of(), "e1",
                "https://one.example");
    }

    private static DeclaredCapability prompt(String name) {
        ObjectNode d = NODES.objectNode().put("name", name);
        return DeclaredCapability.of(PinFormat.MCP_PROMPT, name, OWNER + "_" + name, d, null);
    }

    private static DeclaredCapability resource(String uri) {
        ObjectNode d = NODES.objectNode().put("uri", uri).put("name", "r");
        return DeclaredCapability.of(PinFormat.MCP_RESOURCE, uri, OWNER + "_r", d, null);
    }

    private static DeclaredCapability template(String uriTemplate) {
        ObjectNode d = NODES.objectNode().put("uriTemplate", uriTemplate).put("name", "t");
        return DeclaredCapability.of(PinFormat.MCP_RESOURCE_TEMPLATE, uriTemplate, null, d, null);
    }

    private static String status(List<IntentCapabilitySnapshotEntity> rows, String kind) {
        return rows.stream().filter(r -> r.getKind().equals(kind)).findFirst().orElseThrow().getStatus();
    }

    private static IntentCapabilitySnapshotEntity row(List<IntentCapabilitySnapshotEntity> rows, String key) {
        return rows.stream().filter(r -> r.getUpstreamKey().equals(key)).findFirst().orElseThrow();
    }

    private static IntentCapabilityEventEntity event(SnapshotDiff.Result r, IntentCapabilitySnapshotEntity row) {
        return r.events.stream().filter(e -> e.getSnapshotId().equals(row.getId())).findFirst().orElseThrow();
    }
}
