package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySnapshotChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Review;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Status;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.InstanceOfAssertFactories.MAP;

/**
 * Build order step 96, on a real PostgreSQL: the Relations page lists the fields of the answer shapes the gateway can
 * check, every one written by the customer until two admins mark it written by the system. Marking waits for a second
 * admin in the same inbox as label loosenings; the admin who asked can't approve it; it is bound to the answer shape
 * its tool declared when asked, so a shape that changes leaves the field unmarked and a waiting mark goes stale. One
 * admin takes a mark away, at once. One tenant never sees another's.
 */
@ThrowawayDatabaseTest
// the same set as the other setup tests, so the run reuses their database context instead of opening another
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true",
        "ws.gateway.intent.labels.dev-seed=true"})
class FieldMarksDbTest {

    private static final String REASON = "Our order system writes this field; customers can't edit it.";
    private static final String NOTE = "Checked with the order system's owners.";

    private static final String TOOLS = """
            {"tools": [
              {"name": "get_order", "description": "Returns an order.",
               "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}},
                 "required": ["order_id"]},
               "outputSchema": {"type": "object", "properties": {"order_id": {"type": "string"},
                 "customer": {"type": "object", "properties": {"email": {"type": "string", "format": "email"}}},
                 "note": {"type": "string"}}, "required": ["order_id"]}},
              {"name": "list_all", "description": "Lists everything.", "inputSchema": {"type": "object"},
               "outputSchema": {"type": "object", "additionalProperties": true}},
              {"name": "ping", "description": "Answers.", "inputSchema": {"type": "object"}}
            ]}
            """;

    /** The same server after its answer shape for get_order gained a field. */
    private static final String TOOLS_CHANGED = TOOLS.replace("\"note\": {\"type\": \"string\"}}",
            "\"note\": {\"type\": \"string\"}, \"status\": {\"type\": \"string\"}}");

    @Autowired
    private FieldMarks marks;
    @Autowired
    private SetupReviewService reviews;
    @Autowired
    private IntentFieldMarkRepository markRows;
    @Autowired
    private IntentPendingChangeRepository changes;
    @Autowired
    private LabelStore store;
    @Autowired
    private CapabilitySnapshotStore snapshotStore;
    @Autowired
    private PlatformTransactionManager transactions;

    private long sequence;

    @Test
    void aFieldCountsAsSystemWrittenOnlyOnceASecondAdminApprovesAndWhileItsShapeStays() {
        String tenant = tenant();
        keep(tenant, "orders", TOOLS);

        Map<String, Object> page = page(tenant, "sub-1");
        assertThat(page).containsEntry("toolsWithoutFields", 1).containsEntry("toolsNotCheckable", 0)
                .containsEntry("waitDays", 7);
        assertThat(field(page, "get_order", "order_id")).containsEntry("writer", "customer")
                .containsEntry("state", "not-marked").containsEntry("type", "string");
        assertThat(field(page, "get_order", "customer.email")).containsEntry("format", "email");

        Review waits = marks.ask(tenant, " orders ", "get_order", " order_id ", REASON, "gw-admin", "sub-1",
                Instant.now());
        assertThat(waits.status()).as(String.valueOf(waits.message())).isEqualTo(Status.WAITING);
        assertThat(waits.message()).isEqualTo(FieldMarks.WAITS);
        assertThat(waits.body()).extractingByKey("change").asInstanceOf(MAP)
                .containsEntry("kind", IntentPendingChangeEntity.MARK_SYSTEM_FIELD).containsEntry("draft", null)
                .extractingByKey("summary").asInstanceOf(MAP)
                .containsEntry("title", "Mark the field 'order_id' of 'get_order' as written by the system")
                .containsEntry("secondAdminText", FieldMarks.WAITS);
        UUID changeId = waitingId(waits);
        assertThat(changes.findById(changeId).orElseThrow().getSubjectId())
                .isEqualTo(FieldMarks.subjectOf("MCP", "orders", "get_order", "order_id"));
        assertThat(marks.systemWritten(tenant, "orders", "get_order", "order_id")).as("nothing changes while it waits")
                .isFalse();
        assertThat(field(page(tenant, "sub-1"), "get_order", "order_id")).containsEntry("state", "waiting")
                .extractingByKey("waiting").asInstanceOf(MAP).containsEntry("mine", true);
        assertThat(field(page(tenant, "sub-2"), "get_order", "order_id")).extractingByKey("waiting")
                .asInstanceOf(MAP).containsEntry("mine", false);
        assertThat(marks.ask(tenant, "orders", "get_order", "order_id", REASON, "other", "sub-2", Instant.now())
                .message()).isEqualTo(String.format(FieldMarks.MARK_WAITING, "gw-admin"));

        Review own = reviews.approveChange(tenant, changeId, null, "gw-admin", "sub-1", Instant.now());
        assertThat(own.status()).isEqualTo(Status.FORBIDDEN);
        assertThat(own.message()).isEqualTo(SetupReviewService.OWN_CHANGE);

        Review approved = reviews.approveChange(tenant, changeId, NOTE, "second-admin", "sub-2", Instant.now());
        assertThat(approved.status()).as(String.valueOf(approved.message())).isEqualTo(Status.DONE);
        assertThat(approved.body()).extractingByKey("mark").asInstanceOf(MAP)
                .containsEntry("kind", FieldMarks.SYSTEM_FIELD_WORD).containsEntry("owner", "orders")
                .containsEntry("tool", "get_order").containsEntry("path", "order_id")
                .containsEntry("requestedBy", "gw-admin").containsEntry("approvedBy", "second-admin")
                .containsEntry("note", NOTE).containsEntry("status", "active");
        assertThat(marks.systemWritten(tenant, "orders", "get_order", "order_id")).isTrue();
        assertThat(marks.systemWritten(tenant, "orders", "get_order", "note")).isFalse();
        assertThat(field(page(tenant, "sub-1"), "get_order", "order_id")).containsEntry("writer", "system")
                .containsEntry("state", "marked").containsEntry("waiting", null);
        assertThat(marks.ask(tenant, "orders", "get_order", "order_id", REASON, "gw-admin", "sub-1", Instant.now())
                .message()).isEqualTo(FieldMarks.ALREADY);

        // The tool's answer shape changes: the mark no longer counts, and the page says so.
        keep(tenant, "orders", TOOLS_CHANGED);
        assertThat(marks.systemWritten(tenant, "orders", "get_order", "order_id")).isFalse();
        assertThat(field(page(tenant, "sub-1"), "get_order", "order_id")).containsEntry("writer", "customer")
                .containsEntry("state", "marked-for-older-shape");

        // A waiting mark goes stale when the shape changes before a second admin decides.
        UUID stale = waitingId(marks.ask(tenant, "orders", "get_order", "status", REASON, "gw-admin", "sub-1",
                Instant.now()));
        keep(tenant, "orders", TOOLS);
        Review late = reviews.approveChange(tenant, stale, null, "second-admin", "sub-2", Instant.now());
        assertThat(late.status()).isEqualTo(Status.CONFLICT);
        assertThat(late.message()).isEqualTo(String.format(SetupReviewService.STALE_NOW, FieldMarks.GONE,
                "the Relations page"));
        assertThat(markRows.findByWsTenantNameAndStatus(tenant, IntentFieldMarkEntity.ACTIVE)).hasSize(1);

        // Back on the shape it was set for, the mark counts again; then one admin takes it away, at once.
        assertThat(marks.systemWritten(tenant, "orders", "get_order", "order_id")).isTrue();
        UUID markId = UUID.fromString((String) ((Map<?, ?>) approved.body().get("mark")).get("id"));
        Review removed = marks.remove(tenant, markId, null, "third-admin", "sub-3", Instant.now());
        assertThat(removed.status()).isEqualTo(Status.DONE);
        assertThat(marks.systemWritten(tenant, "orders", "get_order", "order_id")).isFalse();
        assertThat(marks.remove(tenant, markId, null, "third-admin", "sub-3", Instant.now()).message())
                .isEqualTo(FieldMarks.NOT_ACTIVE);
        assertThat(marks.remove(tenant, UUID.randomUUID(), null, "third-admin", "sub-3", Instant.now()).message())
                .isEqualTo(FieldMarks.NO_SUCH_MARK);
        IntentFieldMarkEntity row = markRows.findById(markId).orElseThrow();
        assertThat(row.getRemovedBy()).isEqualTo("third-admin");
        assertThat(row.getRequestedBySub()).isEqualTo("sub-1");
        assertThat(row.getApprovedBySub()).isEqualTo("sub-2");

        // Another tenant never sees or takes away this tenant's marks.
        String other = tenant();
        assertThat(page(other, "sub-1")).extractingByKey("servers").asList().isEmpty();
        assertThat(marks.remove(other, markId, null, "x", "sub-9", Instant.now()).message())
                .isEqualTo(FieldMarks.NO_SUCH_MARK);
    }

    @Test
    void refusesWhatCantBeMarkedAndChangesNothing() {
        String tenant = tenant();
        keep(tenant, "orders", TOOLS);
        Instant now = Instant.now();

        assertThat(marks.ask(tenant, "orders", "get_order", "order_id", "short", "a", "sub-1", now).message())
                .isEqualTo(SetupReviewService.BAD_REASON);
        assertThat(marks.ask(tenant, "nobody", "get_order", "order_id", REASON, "a", "sub-1", now).message())
                .isEqualTo(FieldMarks.NO_SERVER);
        assertThat(marks.ask(tenant, "orders", "ping", "x", REASON, "a", "sub-1", now).message())
                .as("a tool with no answer shape").isEqualTo(FieldMarks.NO_TOOL);
        assertThat(marks.ask(tenant, "orders", "list_all", "x", REASON, "a", "sub-1", now).message())
                .as("an open shape names no fields").isEqualTo(FieldMarks.NO_FIELD);
        assertThat(marks.ask(tenant, "orders", "get_order", "customer", REASON, "a", "sub-1", now).message())
                .as("an object is not a field").isEqualTo(FieldMarks.NO_FIELD);
        assertThat(changes.findByWsTenantNameOrderByRequestedAtDesc(tenant,
                org.springframework.data.domain.PageRequest.of(0, 10))).isEmpty();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> page(String tenant, String sub) {
        Review r = marks.relations(tenant, sub, Instant.now());
        assertThat(r.status()).isEqualTo(Status.DONE);
        return r.body();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> field(Map<String, Object> page, String tool, String path) {
        for (Map<String, Object> s : (List<Map<String, Object>>) page.get("servers")) {
            for (Map<String, Object> t : (List<Map<String, Object>>) s.get("tools")) {
                if (tool.equals(t.get("tool"))) {
                    for (Map<String, Object> f : (List<Map<String, Object>>) t.get("fields")) {
                        if (path.equals(f.get("path"))) {
                            return f;
                        }
                    }
                }
            }
        }
        throw new AssertionError("No field " + path + " of " + tool + " on the page: " + page);
    }

    private static UUID waitingId(Review r) {
        assertThat(r.status()).as(String.valueOf(r.message())).isEqualTo(Status.WAITING);
        return UUID.fromString((String) ((Map<?, ?>) r.body().get("waiting")).get("id"));
    }

    private static String tenant() {
        return "fields-db-" + UUID.randomUUID().toString().substring(0, 8);
    }

    /** Keeps what a server declares, as a connection reads it. */
    private void keep(String tenant, String owner, String saved) {
        List<DeclaredCapability> items = OfflinePins.pinsOf(owner, saved).items();
        Map<String, ListingOutcome> outcomes = new LinkedHashMap<>();
        outcomes.put("TOOL", ListingOutcome.completed(items.size()));
        CapabilitySyncEvent event = new CapabilitySyncEvent(tenant, "MCP", owner, null,
                CapabilitySyncEvent.Trigger.CONNECT, ++sequence, Instant.now(), outcomes, items, List.of(), List.of(),
                "e-" + owner, "https://e-" + owner + ".example", "2025-06-18", null, null);
        new TransactionTemplate(transactions, new DefaultTransactionDefinition(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW)).executeWithoutResult(s ->
                snapshotStore.apply(event, Instant.now()));
        store.onDeclarationsChanged(new CapabilitySnapshotChangedEvent(tenant, "MCP", owner, UUID.randomUUID(), 1));
    }
}
