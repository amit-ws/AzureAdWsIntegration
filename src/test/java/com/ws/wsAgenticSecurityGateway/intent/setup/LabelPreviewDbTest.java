package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.CaptureModelClient;
import com.ws.wsAgenticSecurityGateway.intent.capture.LocalModelSlot;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.service.SetupDraftView;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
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
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.InstanceOfAssertFactories.LIST;
import static org.assertj.core.api.InstanceOfAssertFactories.MAP;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Build order step 42 on a real PostgreSQL: a label tried in preview applies to its tool where it was drafted, decides
 * nothing, and only records what it would have done; another preview of the tool replaces it, and reviewing, closing
 * or stopping it, or its time running out, ends it. Fairly sure reads approved as a group, with one reason, each with
 * every check of a single approval. Review targets date each queue. The local model's suggestions are kept beside a
 * draft and change nothing until an admin approves.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true",
        "ws.gateway.intent.labels.dev-seed=true"})
class LabelPreviewDbTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String REASON = "Checked the server's own documentation for these tools.";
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
    private IntentLabelDraftRepository drafts;
    @Autowired
    private IntentCapabilityDefinitionRepository definitions;
    @Autowired
    private IntentLabelPreviewRepository previewRows;
    @Autowired
    private LabelPreviews previews;
    @Autowired
    private LabelStore store;
    @Autowired
    private CapabilitySnapshotStore snapshotStore;
    @Autowired
    private PdpAuditLogRepository audit;
    @Autowired
    private IntentProperties properties;
    @Autowired
    private PlatformTransactionManager transactions;
    @Autowired
    private org.springframework.context.ApplicationEventPublisher events;

    private long sequence;

    // ── Previews ─────────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    void aLabelInPreviewNoLongerAppliesOnceItsServerIsAtAnotherAddress() {
        String tenant = ready();
        IntentLabelDraftEntity d = draft(tenant, "alphavantage", "GLOBAL_QUOTE");
        started(reviews.preview(tenant, d.getId(), null, "gw-admin", "sub-1", Instant.now()));
        assertThat(previews.forHop(hop("alphavantage", "GLOBAL_QUOTE"), tenant)).isPresent();

        keep(tenant, "alphavantage", read(SAVED.get("alphavantage")), "e-alphavantage-moved");
        // what keeping a listing at a new address announces, as the gateway's pinner does
        events.publishEvent(new com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySnapshotChangedEvent(
                tenant, "MCP", "alphavantage", UUID.randomUUID(), 1));
        previews.forget(tenant);

        assertThat(previews.forHop(hop("alphavantage", "GLOBAL_QUOTE"), tenant))
                .as("the draft was written for the server at its old address").isEmpty();
    }

    @Test
    void aLabelInPreviewAppliesToItsToolWhereItWasDraftedAndOnlyRecordsWhatItWouldHaveDone() throws Exception {
        String tenant = ready();
        IntentLabelDraftEntity d = draft(tenant, "alphavantage", "GLOBAL_QUOTE");

        SetupReviewService.Review r = reviews.preview(tenant, d.getId(), new SetupReviewService.PreviewRequest(null,
                3), "gw-admin", "sub-1", Instant.now());
        assertThat(r.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(r.body()).containsEntry("edited", false).containsEntry("replaced", null);
        UUID id = UUID.fromString((String) r.body().get("preview"));
        assertThat(Instant.parse((String) r.body().get("endsAt")))
                .isCloseTo(Instant.now().plus(3, ChronoUnit.DAYS), org.assertj.core.api.Assertions.within(1,
                        ChronoUnit.MINUTES));

        Hop quote = hop("alphavantage", "GLOBAL_QUOTE");
        LabelPreviews.Applied applied = previews.forHop(quote, tenant).orElseThrow();
        assertThat(applied.id()).isEqualTo(id);
        assertThat(applied.label().effect()).isEqualTo(ToolEffect.READ);
        assertThat(applied.label().targetArg()).isEqualTo(d.getTargetArg());
        assertThat(previews.forHop(hop("alphavantage", "TIME_SERIES_DAILY"), tenant)).isEmpty();
        assertThat(previews.forHop(quote, tenant + "-other")).isEmpty();
        assertThat(store.deciding(tenant).byName(CapabilityType.TOOL, "alphavantage_GLOBAL_QUOTE"))
                .as("a label in preview decides nothing").isEmpty();

        previews.record(tenant, id, quote, IntentMode.ON, "corr-1", "DENY", "intent-unlabelled", allow(), false,
                2_000_000L);
        previews.record(tenant, id, quote, IntentMode.WATCH, "corr-2", "ALLOW", "allow-all", allow(), false,
                1_000_000L);
        previews.record(tenant, id, quote, IntentMode.ON, "corr-3", "REQUIRE_APPROVAL", "ask", null, true, 1_000L);
        Map<String, Object> counts = awaitSteps(tenant, id, 3);
        assertThat(counts).containsEntry("steps", 3L).containsEntry("differ", 1L).containsEntry("failedChecks", 1L)
                .containsEntry("notRecorded", 0L);
        assertThat(counts.get("decided")).isEqualTo(Map.of("allowed", 1L, "asked", 0L, "blocked", 1L));
        assertThat(counts.get("wouldHave")).isEqualTo(Map.of("allowed", 2L, "asked", 0L, "blocked", 0L));

        Map<String, Object> shown = previews.view(tenant, id).orElseThrow();
        assertThat(shown).containsEntry("status", "RUNNING").containsEntry("publishedName",
                "alphavantage_GLOBAL_QUOTE").containsEntry("startedBy", "gw-admin");
        assertThat(shown.get("differing")).asInstanceOf(LIST).singleElement().asInstanceOf(MAP)
                .containsEntry("correlationId", "corr-1").containsEntry("decided", "blocked")
                .containsEntry("would", "allowed").containsEntry("mode", "ON");
        assertThat(previews.view(tenant + "-other", id)).isEmpty();
        assertThat(previews.byCorrelation(tenant, List.of("corr-1", "corr-9"))).containsOnlyKeys("corr-1");
        assertThat(previews.byCorrelation(tenant + "-other", List.of("corr-1"))).isEmpty();
        assertThat(view.draft(tenant, d.getId()).orElseThrow().get("preview")).asInstanceOf(MAP)
                .containsEntry("id", id.toString());
        assertThat(previews.list(tenant).get("running")).asInstanceOf(LIST).hasSize(1);
    }

    @Test
    void anotherPreviewOfTheToolReplacesItAndReviewingRejectingStoppingOrTimeEndsIt() {
        String tenant = ready();
        IntentLabelDraftEntity quote = draft(tenant, "alphavantage", "GLOBAL_QUOTE");
        UUID first = started(reviews.preview(tenant, quote.getId(), null, "gw-admin", "sub-1", Instant.now()));
        SetupReviewService.Review second = reviews.preview(tenant, quote.getId(), new SetupReviewService
                .PreviewRequest(new SetupReviewService.LabelInput("READ", quote.getTargetArg(), false, null, null,
                null, true, "NONE", null), 5), "gw-admin-2", "sub-2", Instant.now());
        assertThat(second.body()).containsEntry("edited", true).containsEntry("replaced", first.toString());
        UUID secondId = started(second);
        assertThat(row(first)).satisfies(p -> {
            assertThat(p.getStatus()).isEqualTo(IntentLabelPreviewEntity.ENDED);
            assertThat(p.getEndedWhy()).isEqualTo(IntentLabelPreviewEntity.REPLACED);
            assertThat(p.getEndedBy()).isEqualTo("gw-admin-2");
        });
        assertThat(previews.forHop(hop("alphavantage", "GLOBAL_QUOTE"), tenant).orElseThrow().label()
                .outsideContent()).isTrue();

        assertThat(reviews.approve(tenant, quote.getId(), new SetupReviewService.ApproveRequest(null, null, null),
                "gw-admin", "sub-1", Instant.now()).status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(row(secondId).getEndedWhy()).isEqualTo(SetupService.APPROVED);
        assertThat(previews.forHop(hop("alphavantage", "GLOBAL_QUOTE"), tenant)).isEmpty();

        IntentLabelDraftEntity daily = draft(tenant, "alphavantage", "TIME_SERIES_DAILY");
        UUID rejected = started(reviews.preview(tenant, daily.getId(), null, "gw-admin", "sub-1", Instant.now()));
        assertThat(reviews.reject(tenant, daily.getId(), "Not the tool we expected here.", "gw-admin", "sub-1",
                Instant.now()).status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(row(rejected).getEndedWhy()).isEqualTo(SetupService.REJECTED);

        IntentLabelDraftEntity overview = draft(tenant, "alphavantage", "COMPANY_OVERVIEW");
        UUID stopped = started(reviews.preview(tenant, overview.getId(), null, "gw-admin", "sub-1", Instant.now()));
        assertThat(reviews.stopPreview(tenant + "-other", stopped, "gw-admin", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.NOT_FOUND);
        assertThat(reviews.stopPreview(tenant, stopped, "gw-admin", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.DONE);
        assertThat(row(stopped).getEndedWhy()).isEqualTo(IntentLabelPreviewEntity.STOPPED);
        assertThat(reviews.stopPreview(tenant, stopped, "gw-admin", Instant.now()).message())
                .isEqualTo(SetupReviewService.PREVIEW_ENDED);
        assertThat(reviews.stopPreview(tenant, UUID.randomUUID(), "gw-admin", Instant.now()).message())
                .isEqualTo(SetupReviewService.NO_SUCH_PREVIEW);

        UUID timed = started(reviews.preview(tenant, overview.getId(), new SetupReviewService.PreviewRequest(null,
                1), "gw-admin", "sub-1", Instant.now()));
        previews.sweep(Instant.now().plus(2, ChronoUnit.DAYS));
        assertThat(row(timed).getEndedWhy()).isEqualTo(IntentLabelPreviewEntity.EXPIRED);
        assertThat(row(timed).getEndedBy()).isNull();

        Map<String, Object> listed = previews.list(tenant);
        assertThat(listed.get("running")).asInstanceOf(LIST).isEmpty();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> ended = (List<Map<String, Object>>) listed.get("ended");
        assertThat(ended).extracting(m -> (String) m.get("endedWhy"))
                .containsExactlyInAnyOrder(IntentLabelPreviewEntity.REPLACED, SetupService.APPROVED,
                        SetupService.REJECTED, IntentLabelPreviewEntity.STOPPED, IntentLabelPreviewEntity.EXPIRED);
    }

    @Test
    void aToolThatChangesTakesItsPreviewWithItsDraftAtOnce() {
        String tenant = ready();
        IntentLabelDraftEntity quote = draft(tenant, "alphavantage", "GLOBAL_QUOTE");
        UUID id = started(reviews.preview(tenant, quote.getId(), null, "gw-admin", "sub-1", Instant.now()));
        assertThat(previews.forHop(hop("alphavantage", "GLOBAL_QUOTE"), tenant)).isPresent();

        keep(tenant, "alphavantage", changed("alphavantage", "GLOBAL_QUOTE"));
        setup.reconcile(tenant, null, null, Instant.now());

        assertThat(previews.forHop(hop("alphavantage", "GLOBAL_QUOTE"), tenant))
                .as("its draft was written for the tool as it was").isEmpty();
        previews.sweep(Instant.now());
        assertThat(row(id).getEndedWhy()).isEqualTo(SetupService.REDRAFTED);
    }

    @Test
    void aPreviewIsRefusedOutsideItsLimits() {
        String tenant = ready();
        IntentLabelDraftEntity quote = draft(tenant, "alphavantage", "GLOBAL_QUOTE");

        for (Integer days : new Integer[]{0, 31}) {
            assertThat(reviews.preview(tenant, quote.getId(), new SetupReviewService.PreviewRequest(null, days),
                    "gw-admin", "sub-1", Instant.now()).message()).isEqualTo(SetupReviewService.PREVIEW_DAYS);
        }
        assertThat(reviews.preview(tenant + "-other", quote.getId(), null, "gw-admin", "sub-1", Instant.now())
                .status()).isEqualTo(SetupReviewService.Status.NOT_FOUND);
        SetupReviewService.Review bad = reviews.preview(tenant, quote.getId(), new SetupReviewService.PreviewRequest(
                new SetupReviewService.LabelInput("READ", "no_such_input", false, null, null, null, false, "NONE",
                        null), null), "gw-admin", "sub-1", Instant.now());
        assertThat(bad.status()).isEqualTo(SetupReviewService.Status.NEEDS_INPUT);
        assertThat(bad.body().get("problems")).asInstanceOf(LIST).isNotEmpty();

        started(reviews.preview(tenant, quote.getId(), null, "gw-admin", "sub-1", Instant.now()));
        for (int i = 1; i < LabelPreviews.MAX_RUNNING; i++) {
            previewRows.saveAndFlush(IntentLabelPreviewEntity.builder().id(UUID.randomUUID()).wsTenantName(tenant)
                    .draftId(UUID.randomUUID()).protocol("MCP").ownerName("elsewhere").kind("TOOL")
                    .upstreamKey("tool_" + i).upstreamKeyS256("k" + i).endpointS256("e-elsewhere").pin("p")
                    .effect("READ").riskTier("NONE").status(IntentLabelPreviewEntity.RUNNING).openSlot(1)
                    .startedAt(LocalDateTime.now(ZoneOffset.UTC)).startedBy("gw-admin")
                    .endsAt(LocalDateTime.now(ZoneOffset.UTC).plusDays(1)).build());
        }
        IntentLabelDraftEntity daily = draft(tenant, "alphavantage", "TIME_SERIES_DAILY");
        assertThat(reviews.preview(tenant, daily.getId(), null, "gw-admin", "sub-1", Instant.now()).message())
                .isEqualTo(SetupReviewService.TOO_MANY_PREVIEWS);
        assertThat(reviews.preview(tenant, quote.getId(), null, "gw-admin", "sub-1", Instant.now()).status())
                .as("replacing a running one isn't one more").isEqualTo(SetupReviewService.Status.DONE);
        assertThat(previews.list(tenant).get("running")).asInstanceOf(LIST).hasSize(LabelPreviews.MAX_RUNNING);

        assertThat(reviews.approve(tenant, quote.getId(), new SetupReviewService.ApproveRequest(null, null, null),
                "gw-admin", "sub-1", Instant.now()).status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(reviews.preview(tenant, quote.getId(), null, "gw-admin", "sub-1", Instant.now()).message())
                .isEqualTo(SetupReviewService.ALREADY_CLOSED);
    }

    // ── Groups ───────────────────────────────────────────────────────────────────────────────────────────────────

    /** A server with plain reads the gateway can only be fairly sure of, and one change. */
    private static final String CATALOG = """
            {"tools": [
              {"name": "get_item", "description": "Returns one item by its id.",
               "inputSchema": {"type": "object", "properties": {"item_id": {"type": "string"}}, "required": ["item_id"]},
               "annotations": {"readOnlyHint": true}},
              {"name": "get_order", "description": "Returns one order by its id.",
               "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
               "annotations": {"readOnlyHint": true}},
              {"name": "get_customer", "description": "Returns one customer by its id.",
               "inputSchema": {"type": "object", "properties": {"customer_id": {"type": "string"}},
                               "required": ["customer_id"]},
               "annotations": {"readOnlyHint": true}},
              {"name": "get_catalog_summary", "description": "Returns a summary of the whole catalog.",
               "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": true}},
              {"name": "update_item", "description": "Updates the title of an item.",
               "inputSchema": {"type": "object", "properties": {"item_id": {"type": "string"}, "title": {"type": "string"}},
                               "required": ["item_id", "title"]}}
            ]}
            """;

    @Test
    void fairlySureReadsThatLookAlikeAreApprovedAsAGroupWithOneReason() {
        String tenant = ready();
        keep(tenant, "catalog", CATALOG);
        setup.reconcile(tenant, null, null, Instant.now());
        Map<String, Object> queue = queue(tenant, "catalog");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> groups = (List<Map<String, Object>>) queue.get("groups");
        assertThat(groups).as("drafts: %s", open(tenant).stream().filter(d -> "catalog".equals(d.getOwnerName()))
                .map(d -> d.getUpstreamKey() + " " + d.getConfidence() + " " + d.getEffect() + " " + d.getTargetArg()
                        + " q" + d.getQuestionCount() + " " + d.getEvidenceJson()).toList()).hasSize(1);
        Map<String, Object> group = groups.get(0);
        assertThat(group).containsEntry("count", 3).containsEntry("overdue", false);
        String gid = (String) group.get("id");
        List<Map<String, Object>> rows = view.drafts(tenant, "MCP", "catalog");
        List<UUID> members = rows.stream().filter(m -> m.get("group") != null
                        && gid.equals(((Map<?, ?>) m.get("group")).get("id")))
                .map(m -> UUID.fromString((String) m.get("id"))).toList();
        assertThat(members).hasSize(3);
        assertThat(rows).filteredOn(m -> "update_item".equals(m.get("name"))).singleElement()
                .satisfies(m -> assertThat(m.get("group")).isNull());
        IntentLabelDraftEntity lone = draft(tenant, "catalog", "get_catalog_summary");
        assertThat(ReviewGroups.of(lone)).as("a fairly sure read, alike with no other").isNotNull();
        assertThat(rows).filteredOn(m -> "get_catalog_summary".equals(m.get("name"))).singleElement()
                .satisfies(m -> assertThat(m.get("group")).as("a group of one isn't shown").isNull());

        assertThat(reviews.approveGroup(tenant, "MCP", "catalog", gid, members, null, "gw-admin", "sub-1",
                Instant.now()).message()).isEqualTo(SetupReviewService.GROUP_REASON);
        assertThat(reviews.approveGroup(tenant, "MCP", "catalog", gid, members, "short", "gw-admin", "sub-1",
                Instant.now()).message()).isEqualTo(SetupReviewService.GROUP_REASON);
        assertThat(reviews.approveGroup(tenant, "MCP", "catalog", "x", members, REASON, "gw-admin", "sub-1",
                Instant.now()).message()).isEqualTo(SetupReviewService.NO_SUCH_GROUP);
        assertThat(reviews.approveGroup(tenant, "MCP", "catalog", gid, List.of(), REASON, "gw-admin", "sub-1",
                Instant.now()).message()).isEqualTo(SetupReviewService.GROUP_SIZE);
        assertThat(store.all(tenant)).as("nothing approved by a refused group").isEmpty();

        IntentLabelDraftEntity order = draft(tenant, "broker", "place_order");
        IntentLabelDraftEntity change = draft(tenant, "catalog", "update_item");
        List<UUID> asked = new ArrayList<>(members);
        asked.add(order.getId());
        asked.add(change.getId());
        SetupReviewService.Review r = reviews.approveGroup(tenant, "MCP", "catalog", gid, asked, REASON,
                "gw-admin", "sub-1", Instant.now());

        assertThat(r.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(r.body()).containsEntry("approved", 3).containsEntry("skipped", 2);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> results = (List<Map<String, Object>>) r.body().get("results");
        assertThat(results).filteredOn(m -> order.getId().toString().equals(m.get("draft"))).singleElement()
                .satisfies(m -> assertThat(m).containsEntry("approved", false)
                        .containsEntry("why", SetupReviewService.NOT_IN_GROUP));
        assertThat(results).filteredOn(m -> change.getId().toString().equals(m.get("draft"))).singleElement()
                .satisfies(m -> assertThat(m).containsEntry("approved", false).containsEntry("why",
                        "Only tools that only read can be approved together. Review it on its own."));
        assertThat(store.all(tenant)).hasSize(3).allSatisfy(l -> {
            assertThat(l.status()).isEqualTo(LabelStatus.APPROVED);
            assertThat(l.label().effect()).isEqualTo(ToolEffect.READ);
            assertThat(l.owner()).isEqualTo("catalog");
            assertThat(l.approvedBy()).isEqualTo("gw-admin");
        });
        assertThat(drafts.findAllById(members)).allSatisfy(d -> {
            assertThat(d.getStatus()).isEqualTo(IntentLabelDraftEntity.CLOSED);
            assertThat(d.getClosedWhy()).isEqualTo(SetupService.APPROVED);
            assertThat(d.getReviewReason()).isEqualTo(REASON);
        });
        assertThat(queue(tenant, "catalog").get("groups")).asInstanceOf(LIST).isEmpty();
        assertThat(drafts.findById(change.getId()).orElseThrow().getStatus())
                .isEqualTo(IntentLabelDraftEntity.OPEN);
    }

    // ── Review targets ───────────────────────────────────────────────────────────────────────────────────────────

    @Test
    void aReviewTargetDatesTheQueueAndShowsWhatIsOverdue() {
        String tenant = ready();
        Map<String, Object> before = queue(tenant, "alphavantage");
        assertThat(before).containsEntry("targetDays", 7).containsEntry("targetSet", false)
                .containsEntry("targetSetBy", null);
        LocalDateTime oldest = open(tenant).stream().filter(d -> "alphavantage".equals(d.getOwnerName()))
                .map(IntentLabelDraftEntity::getCreatedAt).min(LocalDateTime::compareTo).orElseThrow();
        assertThat(Instant.parse((String) before.get("dueAt"))).isEqualTo(oldest.plusDays(7).toInstant(ZoneOffset.UTC));

        assertThat(reviews.setTarget(tenant, "MCP", "alphavantage", 0, "gw-admin", "sub-1", Instant.now()).message())
                .isEqualTo(SetupReviewService.TARGET_DAYS);
        assertThat(reviews.setTarget(tenant, "MCP", "alphavantage", 91, "gw-admin", "sub-1", Instant.now())
                .message()).isEqualTo(SetupReviewService.TARGET_DAYS);
        assertThat(reviews.setTarget(tenant, "MCP", "nowhere", 3, "gw-admin", "sub-1", Instant.now()).message())
                .isEqualTo(SetupReviewService.NO_SUCH_QUEUE);
        assertThat(reviews.setTarget(tenant + "-other", "MCP", "alphavantage", 3, "gw-admin", "sub-1",
                Instant.now()).message()).isEqualTo(SetupReviewService.NO_SUCH_QUEUE);
        SetupReviewService.Review set = reviews.setTarget(tenant, "MCP", "alphavantage", 3, "gw-admin", "sub-1",
                Instant.now());
        assertThat(set.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(set.body()).containsEntry("days", 3).containsEntry("setBy", "gw-admin");
        assertThat(reviews.setTarget(tenant, "MCP", "alphavantage", 4, "gw-admin-2", "sub-2", Instant.now())
                .body()).containsEntry("days", 4).containsEntry("setBy", "gw-admin-2");

        IntentLabelDraftEntity late = draft(tenant, "alphavantage", "GLOBAL_QUOTE");
        // At the precision the database keeps (microseconds): on Linux the clock also gives nanoseconds, which the
        // stored time drops, so the due date read back would differ from one worked out from this value.
        late.setCreatedAt(LocalDateTime.now(ZoneOffset.UTC).minusDays(10).truncatedTo(ChronoUnit.MICROS));
        drafts.saveAndFlush(late);

        Map<String, Object> after = queue(tenant, "alphavantage");
        assertThat(after).containsEntry("targetDays", 4).containsEntry("targetSet", true)
                .containsEntry("targetSetBy", "gw-admin-2").containsEntry("overdue", 1);
        assertThat(((Map<?, ?>) view.queues(tenant).get("totals")).get("overdue")).isEqualTo(1);
        assertThat(view.drafts(tenant, "MCP", "alphavantage")).filteredOn(m -> late.getId().toString()
                .equals(m.get("id"))).singleElement().satisfies(m -> {
            assertThat(m).containsEntry("overdue", true);
            assertThat(Instant.parse((String) m.get("dueAt"))).isEqualTo(late.getCreatedAt().plusDays(4)
                    .toInstant(ZoneOffset.UTC));
        });
        assertThat(view.draft(tenant, late.getId()).orElseThrow()).containsEntry("overdue", true);
        assertThat(queue(tenant, "broker")).containsEntry("targetDays", 7).containsEntry("overdue", 0);
    }

    // ── What people get now ──────────────────────────────────────────────────────────────────────────────────────

    @Test
    void whatPeopleGetFromTheToolNowIsCountedFromItsDecisions() {
        String tenant = ready();
        IntentLabelDraftEntity quote = draft(tenant, "alphavantage", "GLOBAL_QUOTE");
        decision(tenant, "alphavantage_GLOBAL_QUOTE", "ALLOW", "ON", null);
        decision(tenant, "alphavantage_GLOBAL_QUOTE", "DENY", "WATCH", null);
        decision(tenant, "alphavantage_GLOBAL_QUOTE", "REQUIRE_APPROVAL", "ON", null);
        decision(tenant, "alphavantage_GLOBAL_QUOTE", "ALLOW", "ON", "APPROVED_CARD"); // the approval answered it
        decision(tenant, "alphavantage_GLOBAL_QUOTE", "ALLOW", null, null); // before intent states
        decision(tenant, "alphavantage_OVERVIEW", "ALLOW", "ON", null);
        decision(tenant + "-other", "alphavantage_GLOBAL_QUOTE", "ALLOW", "ON", null);

        Map<String, Object> now = (Map<String, Object>) view.draft(tenant, quote.getId()).orElseThrow().get("now");

        assertThat(now).containsEntry("state", "notReviewed").containsEntry("lastDays", 7);
        assertThat(now.get("counts")).isEqualTo(Map.of("allowed", 1L, "asked", 1L, "blocked", 1L));
    }

    // ── The local model's suggestions ────────────────────────────────────────────────────────────────────────────

    @Test
    void theModelsSuggestionIsKeptBesideTheDraftAndChangesNothingUntilAnAdminApproves() throws Exception {
        String tenant = ready();
        IntentLabelDraftEntity d = null;
        String blank = null;
        for (IntentLabelDraftEntity c : open(tenant)) {
            if (c.getRolesJson() == null || !c.getRolesJson().contains("\"role\":null")) {
                continue;
            }
            ModelGapFiller.Question q = ModelGapFiller.question(c, declared(c));
            String input = q == null ? null : q.inputs().stream().filter(i -> i.length() >= ModelGapFiller.MIN_QUOTE)
                    .findFirst().orElse(null);
            if (input != null) {
                d = c;
                blank = input;
                break;
            }
        }
        assertThat(d).as("a draft with a blank input").isNotNull();
        assertThat(drafts.modelCandidates(ModelGapFiller.BLANK_ROLE, 3, LocalDateTime.now(ZoneOffset.UTC)
                .minusMinutes(10), 100_000)).extracting(IntentLabelDraftEntity::getId).contains(d.getId());

        IntentLabelDraftEntity before = drafts.findById(d.getId()).orElseThrow();
        CaptureModelClient client = mock(CaptureModelClient.class);
        HttpResponse<String> answer = response(properties.getCapture().getModelId(), "{\"effect\":{\"answer\":"
                + "\"UNSURE\",\"quote\":\"\"},\"roles\":[{\"input\":\"" + blank + "\",\"role\":\"RECIPIENT\","
                + "\"quote\":\"" + blank + "\"}]}");
        when(client.askLater(anyString(), anyString(), anyString(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(answer));
        ModelGapFiller filler = new ModelGapFiller(drafts, definitions, properties, new LocalModelSlot(),
                Runnable::run, true, client);

        assertThat(filler.ask(d, properties.getSetup().getModel())).isEqualTo(ModelGapFiller.Outcome.ANSWERED);

        IntentLabelDraftEntity after = drafts.findById(d.getId()).orElseThrow();
        assertThat(after.getModelState()).isEqualTo(ModelGapFiller.SUGGESTED);
        assertThat(after.getModelTries()).isEqualTo(1);
        assertThat(after.getModelAskedAt()).isNotNull();
        assertThat(after.getStatus()).isEqualTo(IntentLabelDraftEntity.OPEN);
        assertThat(after).usingRecursiveComparison().comparingOnlyFields("effect", "targetArg", "targetIsList",
                "actionArg", "quantityArg", "recipientArg", "outsideContent", "riskTier", "flags", "confidence",
                "rolesJson", "evidenceJson", "questionsJson", "questionCount", "pin").isEqualTo(before);
        assertThat(store.all(tenant)).as("nothing decides until an admin approves").isEmpty();
        assertThat(drafts.modelCandidates(ModelGapFiller.BLANK_ROLE, 3, LocalDateTime.now(ZoneOffset.UTC)
                .minusMinutes(10), 100_000)).extracting(IntentLabelDraftEntity::getId).doesNotContain(d.getId());

        Map<String, Object> model = (Map<String, Object>) view.draft(tenant, d.getId()).orElseThrow().get("model");
        assertThat(model).containsEntry("state", "suggested").containsEntry("verified", false).containsEntry("tries", 1)
                .containsEntry("modelId", properties.getCapture().getModelId())
                .containsEntry("promptVersion", filler.promptVersion());
        assertThat(model.get("roles")).asInstanceOf(LIST).singleElement().asInstanceOf(MAP)
                .containsEntry("input", blank).containsEntry("role", "RECIPIENT");
        assertThat(view.drafts(tenant, d.getProtocol(),
                d.getOwnerName())).filteredOn(m -> after.getId().toString().equals(m.get("id"))).singleElement()
                .satisfies(m -> assertThat(m).containsEntry("modelState", "suggested"));

        assertThat(drafts.saveModel(d.getId(), "another-pin", ModelGapFiller.FAILED, 2, LocalDateTime.now(), "{}"))
                .as("only for the version it was asked about").isZero();
        assertThat(drafts.saveModel(d.getId(), d.getPin(), ModelGapFiller.FAILED, 2, LocalDateTime.now(), "{}"))
                .isEqualTo(1);
        assertThat(reviews.reject(tenant, d.getId(), "Not the tool we expected here.", "gw-admin", "sub-1",
                Instant.now()).status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(drafts.saveModel(d.getId(), d.getPin(), ModelGapFiller.SUGGESTED, 3, LocalDateTime.now(), "{}"))
                .as("never for a reviewed draft").isZero();
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────────────────

    private String ready() {
        String tenant = "preview-db-" + UUID.randomUUID().toString().substring(0, 8);
        for (String owner : SAVED.keySet()) {
            keep(tenant, owner, read(SAVED.get(owner)));
        }
        setup.reconcile(tenant, null, null, Instant.now());
        return tenant;
    }

    private static PolicyEvaluationResult allow() {
        return PolicyEvaluationResult.builder().decision("ALLOW").decisionBasis("allow-all").build();
    }

    private static Hop hop(String server, String tool) {
        Hop h = new Hop(com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType.TOOL, server + "_" + tool,
                Map.of(), null, RequestContext.empty());
        h.resolve(server, tool);
        return h;
    }

    private static UUID started(SetupReviewService.Review r) {
        assertThat(r.status()).as(r.message()).isEqualTo(SetupReviewService.Status.DONE);
        return UUID.fromString((String) r.body().get("preview"));
    }

    private IntentLabelPreviewEntity row(UUID id) {
        return previewRows.findById(id).orElseThrow();
    }

    private Map<String, Object> awaitSteps(String tenant, UUID id, long steps) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        Map<String, Object> counts = previews.counts(tenant, id);
        while (((Number) counts.get("steps")).longValue() < steps && System.nanoTime() < deadline) {
            Thread.sleep(50);
            counts = previews.counts(tenant, id);
        }
        return counts;
    }

    private void decision(String tenant, String tool, String decision, String mode, String source) {
        audit.saveAndFlush(PdpAuditLog.builder()
                .wsTenantName(tenant)
                .eventType(AuditEventType.PDP_DECISION_RENDERED)
                .status(AuditStatus.SUCCESS)
                .correlationId("c-" + UUID.randomUUID().toString().substring(0, 8))
                .pdpSubject("advisor")
                .pdpResource(tool)
                .pdpAction("toolCall")
                .pdpDecision(decision)
                .intentMode(mode)
                .modeSource(source)
                .build());
    }

    @SuppressWarnings("unchecked")
    private static HttpResponse<String> response(String served, String content) throws Exception {
        HttpResponse<String> r = mock(HttpResponse.class);
        when(r.statusCode()).thenReturn(200);
        when(r.body()).thenReturn(JSON.writeValueAsString(Map.of("model", served, "choices", List.of(Map.of(
                "finish_reason", "stop", "message", Map.of("role", "assistant", "content", content))))));
        return r;
    }

    private String declared(IntentLabelDraftEntity d) {
        return definitions.findBySnapshotIdOrderByFirstSeenAtAsc(d.getSnapshotId()).stream()
                .filter(def -> d.getPin().equals(def.getPin())).map(IntentCapabilityDefinitionEntity::getDefinitionText)
                .findFirst().orElse(null);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> queue(String tenant, String owner) {
        return ((List<Map<String, Object>>) view.queues(tenant).get("owners")).stream()
                .filter(q -> owner.equals(q.get("server"))).findFirst().orElseThrow();
    }

    private List<IntentLabelDraftEntity> open(String tenant) {
        return drafts.findByWsTenantNameAndStatus(tenant, IntentLabelDraftEntity.OPEN);
    }

    private IntentLabelDraftEntity draft(String tenant, String owner, String key) {
        return open(tenant).stream().filter(d -> d.getOwnerName().equals(owner) && d.getUpstreamKey().equals(key))
                .findFirst().orElseThrow();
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

    private void keep(String tenant, String owner, String saved) {
        keep(tenant, owner, saved, "e-" + owner);
    }

    /** As {@link #keep(String, String, String)}, with the server or agent at the given address. */
    private void keep(String tenant, String owner, String saved, String endpoint) {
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
                endpoint, "https://" + owner + ".example", a2a ? null : "2025-06-18", null, null);
        DefaultTransactionDefinition requiresNew = new DefaultTransactionDefinition(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        new TransactionTemplate(transactions, requiresNew).executeWithoutResult(s ->
                snapshotStore.apply(event, Instant.now()));
    }
}
