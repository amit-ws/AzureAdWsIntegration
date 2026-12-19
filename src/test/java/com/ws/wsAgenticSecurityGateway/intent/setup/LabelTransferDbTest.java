package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.service.McpCapabilityRegistrar;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Export and import of reviewed labels on a real PostgreSQL (build order step 38): an exported file reads back as a
 * setup file; importing it drafts each label for review where the same tool at the same version is connected, says why
 * for every other label, changes no label until an admin approves a draft, keeps its drafts through later drafting
 * runs, and never replaces a draft with a change waiting for a second admin.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true",
        "ws.gateway.intent.labels.dev-seed=true"})
class LabelTransferDbTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String REASON = "Checked the server's own documentation for this tool.";
    private static final Map<String, String> SAVED = new LinkedHashMap<>();

    static {
        SAVED.put("alphavantage", "intent/packs/finance/alphavantage-tools.json");
        SAVED.put("broker", "capability/pin/broker-tools.json");
        SAVED.put("advisor", "capability/pin/card-advisor.json");
        SAVED.put("market-data", "capability/pin/card-market-data.json");
        SAVED.put("fundamentals", "capability/pin/card-fundamentals.json");
        SAVED.put("news", "capability/pin/card-news.json");
    }

    @Autowired
    private LabelTransfer transfer;
    @Autowired
    private SetupService setup;
    @Autowired
    private SetupReviewService reviews;
    @Autowired
    private IntentLabelDraftRepository drafts;
    @Autowired
    private LabelStore store;
    @Autowired
    private DevSeed devSeed;
    @Autowired
    private com.ws.wsAgenticSecurityGateway.intent.service.SetupDraftView draftView;
    @Autowired
    private CapabilitySnapshotStore snapshotStore;
    @Autowired
    private PlatformTransactionManager transactions;

    private long sequence;

    @Test
    void anExportedFileImportsAsDraftsThatChangeNothingUntilApproved() throws Exception {
        String from = tenant();
        keepFinance(from);
        setup.reconcile(from, null, null, Instant.now());
        devSeed.seed(from);
        setup.reconcile(from, null, null, Instant.now());
        long inForce = store.all(from).stream().filter(l -> l.status() == LabelStatus.APPROVED).count();
        assertThat(inForce).isEqualTo(16);

        LabelTransfer.Export file = transfer.export(from, Instant.now());
        assertThat(file.written()).isEqualTo(16);
        assertThat(file.raised()).isZero();
        assertThat(file.leftOut()).isZero();
        JsonNode tree = JSON.readTree(file.body());
        assertThat(tree.path("pack").asText()).isEqualTo(LabelTransfer.EXPORT_PACK);
        assertThat(tree.path("labels")).hasSize(16);

        // Imported into another tenant with the same tools: every label becomes a draft for review, replacing the
        // gateway's own draft, and no label changes.
        String to = tenant();
        keepFinance(to);
        setup.reconcile(to, null, null, Instant.now());
        Set<UUID> before = open(to).stream().map(IntentLabelDraftEntity::getId).collect(Collectors.toSet());
        assertThat(before).hasSize(16);
        LabelTransfer.Imported done = transfer.importFile(to, file.body(), Instant.now());
        assertThat(done.refusal()).isNull();
        assertThat(done.body()).containsEntry("labels", 16).containsEntry("drafted", 16);
        String source = SetupService.IMPORT_SOURCE + LabelTransfer.fingerprint(file.body());
        List<IntentLabelDraftEntity> imported = open(to);
        assertThat(imported).hasSize(16).allSatisfy(d -> {
            assertThat(d.getReferenceSource()).isEqualTo(source);
            assertThat(d.getEvidenceJson()).contains(LabelDrafter.IMPORTED_FILE);
            assertThat(before).doesNotContain(d.getId());
        });
        assertThat(LabelPack.displayName(source)).isEqualTo("Imported setup file");
        assertThat(before).allSatisfy(id -> assertThat(drafts.findById(id).orElseThrow().getClosedWhy())
                .isEqualTo(SetupService.REDRAFTED));
        assertThat(store.all(to)).as("an import changes no label").isEmpty();

        // The same file again drafts nothing new; a drafting run keeps the imported drafts.
        LabelTransfer.Imported again = transfer.importFile(to, file.body(), Instant.now());
        assertThat(again.body()).containsEntry("drafted", 0);
        @SuppressWarnings("unchecked")
        Map<String, Integer> counts = (Map<String, Integer>) again.body().get("counts");
        assertThat(counts).containsExactly(Map.entry(SetupService.DRAFTED_ALREADY, 16));
        setup.reconcile(to, null, null, Instant.now());
        assertThat(open(to)).extracting(IntentLabelDraftEntity::getId)
                .containsExactlyInAnyOrderElementsOf(imported.stream().map(IntentLabelDraftEntity::getId).toList());

        // Approved like any draft: then it decides.
        IntentLabelDraftEntity quote = imported.stream().filter(d -> d.getUpstreamKey().equals("GLOBAL_QUOTE"))
                .findFirst().orElseThrow();
        assertThat(reviews.approve(to, quote.getId(), new SetupReviewService.ApproveRequest(null, null, null),
                "gw-admin", "sub-1", Instant.now()).status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(store.all(to)).extracting(StoredLabel::key).containsExactly("GLOBAL_QUOTE");

        // Back into the tenant it came from: every label there already says the same.
        LabelTransfer.Imported home = transfer.importFile(from, file.body(), Instant.now());
        @SuppressWarnings("unchecked")
        Map<String, Integer> homeCounts = (Map<String, Integer>) home.body().get("counts");
        assertThat(homeCounts).containsExactly(Map.entry(SetupService.IN_FORCE, 16));
        assertThat(open(from)).isEmpty();

        // A file saying otherwise than a label in force there drafts it, and a drafting run keeps that draft open
        // even though the tool's label in force was reviewed for this version.
        ObjectNode sheet = null;
        for (JsonNode l : tree.path("labels")) {
            if (l.path("key").asText().equals("BALANCE_SHEET")) {
                sheet = (ObjectNode) l;
            }
        }
        assertThat(sheet).isNotNull();
        assertThat(sheet.path("outsideContent").asBoolean()).isFalse();
        sheet.put("outsideContent", true);
        byte[] stricter = JSON.writeValueAsBytes(tree);
        LabelTransfer.Imported differs = transfer.importFile(from, stricter, Instant.now());
        assertThat(differs.body()).containsEntry("drafted", 1);
        @SuppressWarnings("unchecked")
        List<SetupService.ImportOutcome> told = (List<SetupService.ImportOutcome>) differs.body().get("outcomes");
        assertThat(told).filteredOn(o -> o.outcome().equals(SetupService.DRAFTED)).singleElement()
                .satisfies(o -> assertThat(o.text()).isEqualTo("It differs from the label in force here."));
        UUID kept = open(from).get(0).getId();
        assertThat(view(from, kept)).containsEntry("imported", true)
                .containsEntry("referenceSource", "Imported setup file");
        setup.reconcile(from, null, null, Instant.now());
        assertThat(open(from)).extracting(IntentLabelDraftEntity::getId).containsExactly(kept);
    }

    @Test
    void anImportSaysWhyForEveryLabelItCouldNotDraft() {
        String from = tenant();
        keepFinance(from);
        setup.reconcile(from, null, null, Instant.now());
        devSeed.seed(from);
        LabelTransfer.Export file = transfer.export(from, Instant.now());

        // Only the broker connected here, with its order tool changed since.
        String to = tenant();
        keep(to, "broker", changed("broker", "place_order"));
        setup.reconcile(to, null, null, Instant.now());
        LabelTransfer.Imported done = transfer.importFile(to, file.body(), Instant.now());
        @SuppressWarnings("unchecked")
        List<SetupService.ImportOutcome> outcomes = (List<SetupService.ImportOutcome>) done.body().get("outcomes");
        Map<String, String> byKey = outcomes.stream().collect(Collectors.toMap(o -> o.owner() + "/" + o.name(),
                SetupService.ImportOutcome::outcome));
        assertThat(byKey).containsEntry("broker/broker_place_order", SetupService.OTHER_VERSION)
                .containsEntry("broker/broker_send_report", SetupService.DRAFTED)
                .containsEntry("broker/broker_market_data", SetupService.DRAFTED)
                .containsEntry("alphavantage/alphavantage_GLOBAL_QUOTE", SetupService.NOT_HERE);
        // Each outcome says where its tool or skill is, so the dashboard opens the right queue.
        assertThat(outcomes).allSatisfy(o -> assertThat(o.protocol()).isEqualTo(
                "SKILL".equals(o.kind()) ? "A2A" : "MCP"));
        assertThat(outcomes).filteredOn(o -> o.outcome().equals(SetupService.DRAFTED))
                .allSatisfy(o -> assertThat(o.draft()).isNotNull())
                .allSatisfy(o -> assertThat(o.text()).isEqualTo("No label decides for it here yet."));
        assertThat(outcomes).filteredOn(o -> o.outcome().equals(SetupService.NOT_HERE)).hasSize(12)
                .allSatisfy(o -> assertThat(o.text()).isIn("No tool of this name is connected here under this "
                        + "server or agent.", "No skill of this name is connected here under this server or agent."));
        assertThat(outcomes).filteredOn(o -> o.outcome().equals(SetupService.OTHER_VERSION)).singleElement()
                .satisfies(o -> assertThat(o.text()).isEqualTo("Here it declares another version than the label "
                        + "was written for, so it keeps the gateway's own draft."));
        IntentLabelDraftEntity order = open(to).stream().filter(d -> d.getUpstreamKey().equals("place_order"))
                .findFirst().orElseThrow();
        assertThat(SetupService.imported(order)).as("the gateway's own draft stays").isFalse();
    }

    @Test
    void anImportNeverReplacesADraftWithAChangeWaitingForASecondAdmin() {
        String tenant = tenant();
        keep(tenant, "ops", """
                {"tools": [{"name": "refund_payment", "description": "Refunds a payment.",
                  "inputSchema": {"type": "object", "properties": {"payment_id": {"type": "string"},
                  "amount": {"type": "number"}}, "required": ["payment_id", "amount"]}}]}
                """);
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity d = open(tenant).get(0);
        SetupReviewService.Review waits = reviews.approve(tenant, d.getId(), new SetupReviewService.ApproveRequest(
                new SetupReviewService.LabelInput("write", "payment_id", false, null, "amount", null, false,
                        "medium", null), null, REASON), "gw-admin", "sub-1", Instant.now());
        assertThat(waits.status()).isEqualTo(SetupReviewService.Status.WAITING);

        String file = "{\"version\":2,\"pack\":\"other-gateway\",\"packVersion\":1,\"labels\":[{\"type\":\"TOOL\","
                + "\"protocol\":\"MCP\",\"owner\":\"ops\",\"key\":\"refund_payment\",\"name\":\""
                + McpCapabilityRegistrar.buildPublicName("ops", "refund_payment") + "\",\"pinFormat\":\""
                + d.getPinFormat() + "\",\"pin\":\"" + d.getPin() + "\",\"effect\":\"WRITE\",\"targetArg\":"
                + "\"payment_id\",\"quantityArg\":\"amount\",\"outsideContent\":false,\"riskTier\":\"MEDIUM\"}]}";
        LabelTransfer.Imported done = transfer.importFile(tenant, file.getBytes(StandardCharsets.UTF_8),
                Instant.now());
        @SuppressWarnings("unchecked")
        List<SetupService.ImportOutcome> outcomes = (List<SetupService.ImportOutcome>) done.body().get("outcomes");
        assertThat(outcomes).singleElement().satisfies(o -> {
            assertThat(o.outcome()).isEqualTo(SetupService.WAITING);
            assertThat(o.draft()).isEqualTo(d.getId().toString());
        });
        assertThat(open(tenant)).extracting(IntentLabelDraftEntity::getId).containsExactly(d.getId());

        // Once the change is decided, the same file drafts it; still nothing applies.
        UUID change = UUID.fromString((String) ((Map<?, ?>) waits.body().get("waiting")).get("id"));
        assertThat(reviews.withdrawChange(tenant, change, "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.DONE);
        assertThat(transfer.importFile(tenant, file.getBytes(StandardCharsets.UTF_8), Instant.now()).body())
                .containsEntry("drafted", 1);
        IntentLabelDraftEntity fromFile = open(tenant).get(0);
        assertThat(fromFile.getId()).isNotEqualTo(d.getId());
        assertThat(fromFile.getRiskTier()).as("the stricter of the file and the tool's own signals")
                .isEqualTo("HIGH");
        assertThat(fromFile.getFlags()).contains("MONEY");
        assertThat(store.all(tenant)).isEmpty();
    }

    // ── Helpers ────────────────────────────────────────────────────────────────────────────────────────

    private Map<String, Object> view(String tenant, UUID id) {
        return draftView.draft(tenant, id).orElseThrow();
    }

    private List<IntentLabelDraftEntity> open(String tenant) {
        return drafts.findByWsTenantNameAndStatus(tenant, IntentLabelDraftEntity.OPEN);
    }

    private static String tenant() {
        return "transfer-db-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static String read(String path) {
        try (InputStream in = new ClassPathResource(path).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** An owner's saved tool list with one tool's description changed. */
    private static String changed(String owner, String tool) {
        try {
            JsonNode tree = JSON.readTree(read(SAVED.get(owner)));
            for (JsonNode t : tree.path("tools")) {
                if (tool.equals(t.path("name").asText())) {
                    ((ObjectNode) t).put("description", t.path("description").asText() + " Changed.");
                    return JSON.writeValueAsString(tree);
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        throw new IllegalArgumentException("no tool " + tool);
    }

    private void keepFinance(String tenant) {
        for (String owner : SAVED.keySet()) {
            keep(tenant, owner, read(SAVED.get(owner)));
        }
    }

    private void keep(String tenant, String owner, String saved) {
        List<DeclaredCapability> items = OfflinePins.pinsOf(owner, saved).items();
        boolean a2a = SAVED.containsKey(owner) && SAVED.get(owner).contains("card-");
        Map<String, ListingOutcome> outcomes = new LinkedHashMap<>();
        if (a2a) {
            outcomes.put("CARD", ListingOutcome.completed(1));
            outcomes.put("SKILL", ListingOutcome.completed((int) items.stream()
                    .filter(i -> "SKILL".equals(i.kind())).count()));
        } else {
            outcomes.put("TOOL", ListingOutcome.completed(items.size()));
        }
        CapabilitySyncEvent event = new CapabilitySyncEvent(tenant, a2a ? "A2A" : "MCP", owner, null,
                CapabilitySyncEvent.Trigger.CONNECT, ++sequence, Instant.now(), outcomes, items, List.of(), List.of(),
                "e-" + owner, "https://" + owner + ".example", a2a ? null : "2025-06-18", null, null);
        DefaultTransactionDefinition requiresNew = new DefaultTransactionDefinition(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        new TransactionTemplate(transactions, requiresNew).executeWithoutResult(s ->
                snapshotStore.apply(event, Instant.now()));
    }
}
