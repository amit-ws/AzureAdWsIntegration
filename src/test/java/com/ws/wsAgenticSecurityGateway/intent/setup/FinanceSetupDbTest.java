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
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.SetupDraftView;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Finance set up through the Intent setup page like any customer's setup, on a real PostgreSQL (build order step 43):
 * the gateway drafts finance from what its tools declare (no config pack shipped with the gateway is read), an admin
 * tunes and approves each draft on the review route, and the chosen labels export as the finance setup, which is the
 * reference pack the gateway ships: one path for reference and customer setups. "Draft again" re-drafts a server's or
 * agent's tools with the label in force as their reference, never loosening it and keeping its note; a review never
 * drops a note unseen.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true",
        "ws.gateway.intent.labels.dev-seed=true"})
class FinanceSetupDbTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String REASON = "Checked against the server's own documentation and the finance demo.";
    private static final LabelPack PACK = LabelPack.load(LabelPack.FINANCE);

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
    private SetupService setup;
    @Autowired
    private SetupReviewService reviews;
    @Autowired
    private SetupDraftView view;
    @Autowired
    private LabelTransfer transfer;
    @Autowired
    private IntentLabelDraftRepository drafts;
    @Autowired
    private LabelStore store;
    @Autowired
    private DevSeed devSeed;
    @Autowired
    private LabelUpkeep upkeep;
    @Autowired
    private CapabilitySnapshotStore snapshotStore;
    @Autowired
    private PlatformTransactionManager transactions;

    private long sequence;

    @Test
    @DisplayName("finance is drafted from what it declares, tuned and approved on the review route, and its chosen "
            + "labels export as the finance reference pack the gateway ships")
    void financeThroughThePageIsTheReferencePack() throws IOException {
        String tenant = tenant();
        keepFinance(tenant);
        assertThat(setup.reconcile(tenant, null, null, Instant.now()).drafted()).isEqualTo(16);
        List<IntentLabelDraftEntity> open = open(tenant);
        assertThat(open).hasSize(16).allSatisfy(d -> {
            assertThat(d.getWhy()).isEqualTo("NEW");
            assertThat(d.getReferenceSource()).as("no config pack shipped with the gateway is read").isNull();
            assertThat(d.getNote()).isNull();
        });
        // What the tools declare can't say what only a person knows: a trade's risk and what it acts on, and what the
        // two sample stand-ins do. Everything else drafts exactly as the reference pack labels it.
        IntentLabelDraftEntity order = draft(tenant, "broker", "place_order");
        assertThat(order.getEffect()).isEqualTo("WRITE");
        assertThat(order.getRiskTier()).isEqualTo("MEDIUM");
        assertThat(order.getTargetArg()).isNull();
        assertThat(order.getConfidence()).isEqualTo("LOW");
        assertThat(draft(tenant, "broker", "news_sentiment").getEffect()).isNull();
        assertThat(draft(tenant, "broker", "market_data").getEffect()).isNull();

        List<String> chosen = new ArrayList<>();
        for (LabelPack.PackLabel p : PACK.labels()) {
            IntentLabelDraftEntity d = draft(tenant, p.owner(), p.key());
            SetupReviewService.Review r = reviews.approve(tenant, d.getId(),
                    new SetupReviewService.ApproveRequest(input(p), null, REASON), "Finance Admin", "sub-fin",
                    Instant.now());
            assertThat(r.status()).as(p.key() + " " + r.message() + " " + r.body())
                    .isEqualTo(SetupReviewService.Status.DONE);
            StoredLabel l = label(tenant, p.owner(), p.key());
            assertThat(l.source()).isEqualTo(LabelPack.REVIEWED_DRAFT + d.getId());
            assertThat(l.approvedBy()).isEqualTo("Finance Admin");
            chosen.add(l.id().toString());
        }
        // A label approved for another tool isn't part of the finance setup: only the chosen labels go out.
        assertThat(open(tenant)).isEmpty();

        LabelTransfer.Export file = transfer.export(tenant,
                new LabelTransfer.ExportRequest("finance", PACK.packVersion(), chosen), Instant.now());
        assertThat(file.written()).isEqualTo(16);
        assertThat(file.leftOut()).isZero();
        assertThat(file.fileName()).isEqualTo("finance-setup-v" + PACK.packVersion() + ".json");
        LabelPack exported = LabelPack.parse(new ByteArrayInputStream(file.body()), "export");
        assertThat(exported.id()).isEqualTo("finance");
        assertThat(exported.packVersion()).isEqualTo(PACK.packVersion());
        assertThat(exported.labels()).hasSize(PACK.labels().size());
        for (LabelPack.PackLabel p : PACK.labels()) {
            LabelPack.PackLabel e = exported.labels().stream().filter(x -> x.owner().equals(p.owner())
                    && x.key().equals(p.key()) && x.type() == p.type()).findFirst().orElseThrow();
            assertThat(e.pin()).isEqualTo(p.pin());
            assertThat(e.contentJson()).as("the shipped label for %s is the one reviewed on the page", p.key())
                    .isEqualTo(p.contentJson());
        }
    }

    @Test
    @DisplayName("every label the gateway ships could have been approved on the page as it is")
    void everyShippedLabelPassesThePagesRules() throws IOException {
        for (LabelPack.PackLabel p : PACK.labels()) {
            ToolLabel l = p.label();
            ReviewRules.Proposed proposed = new ReviewRules.Proposed(l.effect(), l.targetArg(), l.targetIsList(),
                    l.sideArg(), l.quantityArg(), l.recipientArg(), l.outsideContent(), p.riskTier(), l.note());
            String declared = null;
            for (DeclaredCapability d : OfflinePins.pinsOf(p.owner(), read(SAVED.get(p.owner()))).items()) {
                if (d.upstreamKey().equals(p.key()) && d.format().kind().equals(p.type().name())) {
                    declared = d.definitionText();
                }
            }
            assertThat(declared).as(p.key()).isNotNull();
            assertThat(ReviewRules.problems(p.type(), proposed, ReviewRules.inputNames(declared)))
                    .as("what the page says of %s", p.key()).isEmpty();
        }
    }

    @Test
    @DisplayName("Draft again: each tool gets a draft reading its label in force, with its note; it stays open until "
            + "reviewed; approving it as drafted records a person's review and keeps the label as it was")
    void draftAgainReadsTheLabelInForce() {
        String tenant = tenant();
        keepFinance(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        assertThat(devSeed.seed(tenant).approved()).isEqualTo(16);
        setup.reconcile(tenant, null, null, Instant.now());
        assertThat(open(tenant)).isEmpty();
        StoredLabel before = label(tenant, "broker", "place_order");

        SetupReviewService.Review again = reviews.draftAgain(tenant, "MCP", "broker", "Admin One", "sub-1",
                Instant.now());
        assertThat(again.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(again.body()).containsEntry("listed", 4).containsEntry("drafted", 4).containsEntry("kept", 0);
        assertThat(again.body().get("text").toString()).startsWith("4 drafts written.");
        assertThat(open(tenant)).hasSize(4).allSatisfy(d -> {
            assertThat(d.getWhy()).isEqualTo(SetupService.AGAIN);
            assertThat(d.getReferenceSource()).startsWith(SetupService.IN_FORCE_SOURCE);
            assertThat(d.getAskedBy()).isEqualTo("Admin One");
            assertThat(d.getAskedBySub()).isEqualTo("sub-1");
            StoredLabel l = label(tenant, d.getOwnerName(), d.getUpstreamKey());
            assertThat(d.getNote()).as("it starts with the label's note").isEqualTo(l.label().note());
            assertThat(d.getLabelVersion()).isEqualTo(l.version());
        });
        IntentLabelDraftEntity d = draft(tenant, "broker", "place_order");
        assertThat(d.getEffect()).isEqualTo("WRITE");
        assertThat(d.getRiskTier()).as("never looser than the label approved").isEqualTo("HIGH");
        assertThat(d.getTargetArg()).isEqualTo("symbol");
        assertThat(d.getActionArg()).isEqualTo("side");
        assertThat(d.getQuantityArg()).isEqualTo("quantity");
        Map<String, Object> shown = view.draft(tenant, d.getId()).orElseThrow();
        assertThat(shown).containsEntry("why", "again").containsEntry("askedBy", "Admin One")
                .containsEntry("referenceSource", "Label in force").containsEntry("labelNote", d.getNote());
        assertThat(shown.get("current")).as("the note in force, next to the one the draft starts with")
                .asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.MAP)
                .containsEntry("note", before.label().note());

        assertThat(setup.reconcile(tenant, null, null, Instant.now()).closed())
                .as("the gateway's own run leaves a draft an admin asked for open").isZero();
        assertThat(open(tenant)).hasSize(4);
        SetupReviewService.Review twice = reviews.draftAgain(tenant, "MCP", "broker", "Admin One", "sub-1",
                Instant.now());
        assertThat(twice.body()).containsEntry("drafted", 0).containsEntry("kept", 4);

        SetupReviewService.Review r = reviews.approve(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(null, before.version(), null), "Admin One", "sub-1",
                Instant.now());
        assertThat(r.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(r.body()).containsEntry("closedWhy", SetupService.APPROVED);
        StoredLabel after = label(tenant, "broker", "place_order");
        assertThat(after.version()).isEqualTo(before.version() + 1);
        assertThat(after.approvedBy()).isEqualTo("Admin One");
        assertThat(after.source()).isEqualTo(LabelPack.REVIEWED_DRAFT + d.getId());
        assertThat(LabelPack.contentJson(after.label(), after.riskTier()))
                .as("the label says what it said, note included").isEqualTo(
                        LabelPack.contentJson(before.label(), before.riskTier()));
        assertThat(devSeed.seed(tenant).changed()).as("the development setup leaves a person's label alone").isFalse();
    }

    @Test
    @DisplayName("Draft again leaves a rejected version held back, a change waiting for a second admin and a draft "
            + "from an imported file as they are; another server or agent is not touched")
    void draftAgainLeavesWhatAPersonIsDeciding() throws IOException {
        String tenant = tenant();
        keepFinance(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        devSeed.seed(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        reviews.draftAgain(tenant, "MCP", "broker", "Admin One", "sub-1", Instant.now());

        // A setup file with another note for one tool: its draft comes from the file.
        StoredLabel sentiment = label(tenant, "broker", "news_sentiment");
        ObjectNode one = (ObjectNode) JSON.readTree(transfer.export(tenant, new LabelTransfer.ExportRequest("one-tool", 1,
                List.of(sentiment.id().toString())), Instant.now()).body());
        ((ObjectNode) one.path("labels").get(0)).put("note", "Headline sentiment, from the file.");
        assertThat(transfer.importFile(tenant, JSON.writeValueAsBytes(one), Instant.now()).refusal()).isNull();
        IntentLabelDraftEntity fromFile = draft(tenant, "broker", "news_sentiment");
        assertThat(fromFile.getReferenceSource()).startsWith(SetupService.IMPORT_SOURCE);
        assertThat(fromFile.getNote()).isEqualTo("Headline sentiment, from the file.");

        IntentLabelDraftEntity market = draft(tenant, "broker", "market_data");
        assertThat(reviews.reject(tenant, market.getId(), "Keep the label as it is.", "Admin One", "sub-1",
                Instant.now()).status()).isEqualTo(SetupReviewService.Status.DONE);
        IntentLabelDraftEntity report = draft(tenant, "broker", "send_report");
        StoredLabel inForce = label(tenant, "broker", "send_report");
        SetupReviewService.Review loosen = reviews.approve(tenant, report.getId(),
                new SetupReviewService.ApproveRequest(new SetupReviewService.LabelInput("read", null, false, null,
                        null, null, false, "none", null), inForce.version(), REASON), "Admin One", "sub-1",
                Instant.now());
        assertThat(loosen.status()).as(String.valueOf(loosen.body())).isEqualTo(SetupReviewService.Status.WAITING);

        SetupReviewService.Review again = reviews.draftAgain(tenant, "MCP", "broker", "Admin Two", "sub-2",
                Instant.now());
        assertThat(again.body()).containsEntry("held", 1).containsEntry("waiting", 1).containsEntry("kept", 2)
                .containsEntry("drafted", 0);
        assertThat(again.body().get("text").toString()).contains("1 was held back").contains("waiting for a second");
        assertThat(drafts.findById(report.getId()).orElseThrow().getStatus()).isEqualTo(IntentLabelDraftEntity.OPEN);
        assertThat(draft(tenant, "broker", "news_sentiment").getId()).as("the file's draft stays as it is")
                .isEqualTo(fromFile.getId());

        assertThat(reviews.reopen(tenant, market.getId(), "Admin One", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.DONE);
        assertThat(reviews.draftAgain(tenant, "MCP", "broker", "Admin Two", "sub-2", Instant.now()).body())
                .as("put back for review, it is drafted again").containsEntry("drafted", 1).containsEntry("held", 0);
        assertThat(open(tenant)).noneMatch(x -> !x.getOwnerName().equals("broker"));
        assertThat(reviews.draftAgain(tenant, "MCP", "nobody", "Admin Two", "sub-2", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.NOT_FOUND);
    }

    @Test
    @DisplayName("a review never drops a note unseen: a changed tool's draft starts with its label's note, and a note "
            + "longer than the page allows must be shortened before it is approved")
    void notesAreKeptThroughAReview() throws IOException {
        String tenant = tenant();
        keepFinance(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        devSeed.seed(tenant);
        StoredLabel quote = label(tenant, "alphavantage", "GLOBAL_QUOTE");
        assertThat(quote.label().note()).isNotBlank();

        keep(tenant, "alphavantage", changed("alphavantage", "GLOBAL_QUOTE"));
        upkeep.upkeep(tenant);
        setup.reconcile(tenant, "MCP", "alphavantage", Instant.now());
        IntentLabelDraftEntity changed = draft(tenant, "alphavantage", "GLOBAL_QUOTE");
        assertThat(changed.getWhy()).isEqualTo("CHANGED");
        assertThat(changed.getNote()).as("the approved note is kept for review").isEqualTo(quote.label().note());
        SetupReviewService.Review r = reviews.approve(tenant, changed.getId(),
                new SetupReviewService.ApproveRequest(null, quote.version(), null), "Admin One", "sub-1",
                Instant.now());
        assertThat(r.status()).as(String.valueOf(r.body())).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(label(tenant, "alphavantage", "GLOBAL_QUOTE").label().note()).isEqualTo(quote.label().note());

        // A setup file can carry a note longer than the page allows: its draft keeps it, and the admin shortens it.
        ObjectNode file = (ObjectNode) JSON.readTree(transfer.export(tenant, Instant.now()).body());
        for (JsonNode l : file.path("labels")) {
            if ("EARNINGS".equals(l.path("key").asText())) {
                ((ObjectNode) l).put("note", "x".repeat(350));
            }
        }
        LabelTransfer.Imported imported = transfer.importFile(tenant, JSON.writeValueAsBytes(file), Instant.now());
        assertThat(imported.refusal()).isNull();
        IntentLabelDraftEntity earnings = draft(tenant, "alphavantage", "EARNINGS");
        assertThat(earnings.getNote()).hasSize(350);
        StoredLabel inForce = label(tenant, "alphavantage", "EARNINGS");
        SetupReviewService.Review asIs = reviews.approve(tenant, earnings.getId(),
                new SetupReviewService.ApproveRequest(null, inForce.version(), null), "Admin One", "sub-1",
                Instant.now());
        assertThat(asIs.status()).isEqualTo(SetupReviewService.Status.NEEDS_INPUT);
        assertThat(asIs.body().get("problems").toString()).contains("Keep the note to 300 characters.");
        SetupReviewService.Review shortened = reviews.approve(tenant, earnings.getId(),
                new SetupReviewService.ApproveRequest(new SetupReviewService.LabelInput("read", "symbol", false, null,
                        null, null, false, "none", "Earnings history for one symbol."), inForce.version(), null),
                "Admin One", "sub-1", Instant.now());
        assertThat(shortened.status()).as(String.valueOf(shortened.body())).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(shortened.body()).as("a changed note is the admin's own writing")
                .containsEntry("closedWhy", SetupService.EDITED);
        assertThat(label(tenant, "alphavantage", "EARNINGS").label().note())
                .isEqualTo("Earnings history for one symbol.");
    }

    @Test
    @DisplayName("an export of chosen labels names the setup and its version, leaves out what no longer decides and "
            + "refuses a request it can't use")
    void anExportOfChosenLabels() throws IOException {
        String tenant = tenant();
        keepFinance(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        devSeed.seed(tenant);
        List<String> chosen = List.of(label(tenant, "broker", "place_order").id().toString(),
                label(tenant, "news", "sentiment").id().toString(), UUID.randomUUID().toString());
        LabelTransfer.Export file = transfer.export(tenant,
                new LabelTransfer.ExportRequest("acme-trading", 7, chosen), Instant.now());
        assertThat(file.written()).isEqualTo(2);
        assertThat(file.leftOut()).as("chosen, but deciding nothing here").isEqualTo(1);
        JsonNode tree = JSON.readTree(file.body());
        assertThat(tree.path("pack").asText()).isEqualTo("acme-trading");
        assertThat(tree.path("packVersion").asInt()).isEqualTo(7);
        assertThat(tree.path("about").asText()).startsWith("The acme-trading setup, version 7, reviewed on the "
                + "Intent setup page. Tool and skill labels exported from the gateway on ");
        assertThat(tree.path("labels")).extracting(n -> n.path("key").asText())
                .containsExactlyInAnyOrder("place_order", "sentiment");

        assertThat(transfer.export(tenant, new LabelTransfer.ExportRequest("acme-trading", 7,
                List.of(UUID.randomUUID().toString())), Instant.now())).as("none of them decides here").isNull();
        assertThat(LabelTransfer.refusal(new LabelTransfer.ExportRequest("Finance!", 1, chosen)))
                .isEqualTo(LabelTransfer.BAD_NAME);
        assertThat(LabelTransfer.refusal(new LabelTransfer.ExportRequest("finance", 0, chosen)))
                .isEqualTo(LabelTransfer.BAD_VERSION);
        assertThat(LabelTransfer.refusal(new LabelTransfer.ExportRequest("finance", 3, List.of())))
                .isEqualTo(LabelTransfer.CHOOSE_LABELS);
        assertThat(LabelTransfer.refusal(new LabelTransfer.ExportRequest("finance", 3, List.of("not-an-id"))))
                .isEqualTo(LabelTransfer.CHOOSE_LABELS);
        assertThat(LabelTransfer.refusal(new LabelTransfer.ExportRequest("finance", 3, chosen))).isNull();
    }

    // ── Helpers ────────────────────────────────────────────────────────────────────────────────────────

    /** The pack label as the page would send it. */
    private static SetupReviewService.LabelInput input(LabelPack.PackLabel p) {
        ToolLabel l = p.label();
        // Build order step 84: the values its scope inputs may take, as the admin enters them on the page.
        return new SetupReviewService.LabelInput(l.effect().name().toLowerCase(Locale.ROOT), l.targetArg(),
                l.targetIsList(), l.sideArg(), l.quantityArg(), l.recipientArg(), l.outsideContent(),
                p.riskTier().name().toLowerCase(Locale.ROOT), l.note(), l.scopes());
    }

    private List<IntentLabelDraftEntity> open(String tenant) {
        return drafts.findByWsTenantNameAndStatus(tenant, IntentLabelDraftEntity.OPEN);
    }

    private IntentLabelDraftEntity draft(String tenant, String owner, String key) {
        return open(tenant).stream().filter(d -> d.getOwnerName().equals(owner) && d.getUpstreamKey().equals(key))
                .findFirst().orElseThrow();
    }

    private StoredLabel label(String tenant, String owner, String key) {
        return store.all(tenant).stream().filter(l -> l.owner().equals(owner) && l.key().equals(key)
                        && (l.status() == LabelStatus.APPROVED || l.status() == LabelStatus.STALE))
                .findFirst().orElseThrow();
    }

    private static String tenant() {
        return "finance-db-" + UUID.randomUUID().toString().substring(0, 8);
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
        boolean a2a = SAVED.get(owner).contains("card-");
        Map<String, ListingOutcome> outcomes = new LinkedHashMap<>();
        if (a2a) {
            outcomes.put("CARD", ListingOutcome.completed(1));
            outcomes.put("SKILL", ListingOutcome.completed((int) items.stream()
                    .filter(i -> "SKILL".equals(i.kind())).count()));
        } else {
            outcomes.put("TOOL", ListingOutcome.completed(items.size()));
        }
        String endpoint = "e-" + owner;
        CapabilitySyncEvent event = new CapabilitySyncEvent(tenant, a2a ? "A2A" : "MCP", owner, null,
                CapabilitySyncEvent.Trigger.CONNECT, ++sequence, Instant.now(), outcomes, items, List.of(), List.of(),
                endpoint, "https://" + owner + ".example", a2a ? null : "2025-06-18", null, null);
        DefaultTransactionDefinition requiresNew = new DefaultTransactionDefinition(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        new TransactionTemplate(transactions, requiresNew).executeWithoutResult(s ->
                snapshotStore.apply(event, Instant.now()));
    }
}
