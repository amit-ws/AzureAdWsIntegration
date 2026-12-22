package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.SetupDraftView;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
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
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.InstanceOfAssertFactories.LIST;
import static org.assertj.core.api.InstanceOfAssertFactories.MAP;

/**
 * An admin's review of drafted labels on a real PostgreSQL (build order step 37): an approval writes a label the checks
 * use, with who wrote and who approved it in its history; a loosening needs a reason; an edit is checked against the
 * tool's own inputs; the label in force must be the one the admin saw; a rejection holds its version back until it's
 * put back for review or the tool changes; approving many takes only sure reads; two admins at once leave one label
 * version; and one tenant never reviews another's drafts.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true",
        "ws.gateway.intent.labels.dev-seed=true"})
class SetupReviewServiceDbTest {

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
    private SetupService setup;
    @Autowired
    private SetupReviewService reviews;
    @Autowired
    private LabelTransfer transfer;
    @Autowired
    private SetupDraftView view;
    @Autowired
    private IntentLabelDraftRepository drafts;
    @Autowired
    private IntentLabelRepository labelRows;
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
    void aLabelApprovedBeforeInputsHadRolesIsDraftedForThemAndApprovingThemTakesAReasonOnItsOwn() {
        String tenant = tenant();
        keepFinance(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        devSeed.seed(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        StoredLabel before = label(tenant, "alphavantage", "GLOBAL_QUOTE");
        assertThat(before.label().inputs()).as("the config pack gives its inputs roles").isNotEmpty();
        assertThat(open(tenant)).noneMatch(x -> "GLOBAL_QUOTE".equals(x.getUpstreamKey()));

        // Build order step 83: as a label approved before inputs had roles is stored, with none at all.
        IntentLabelEntity row = labelRows.findById(before.id()).orElseThrow();
        row.setInputRoles(null);
        labelRows.save(row);
        store.forget(tenant);
        assertThat(label(tenant, "alphavantage", "GLOBAL_QUOTE").label().uncovered(Map.of("symbol", "MSFT",
                "datatype", "csv"))).as("its other inputs ask").containsExactly("datatype");

        SetupService.Result r = setup.reconcile(tenant, "MCP", "alphavantage", Instant.now());
        assertThat(r.drafted()).isEqualTo(1);
        IntentLabelDraftEntity d = draft(tenant, "alphavantage", "GLOBAL_QUOTE");
        assertThat(d.getWhy()).isEqualTo(SetupService.INPUTS);
        assertThat(d.getLabelId()).isEqualTo(before.id());
        assertThat(d.getReferenceSource()).as("read like a label drafted again: nothing else loosens")
                .isEqualTo(SetupService.IN_FORCE_SOURCE + before.id() + "/" + before.version());
        assertThat(store.deciding(tenant).size()).as("the label in force keeps deciding").isEqualTo(16);
        SetupService.Result again = setup.reconcile(tenant, "MCP", "alphavantage", Instant.now());
        assertThat(again.drafted()).isZero();
        assertThat(again.kept()).isEqualTo(1);
        assertThat(draft(tenant, "alphavantage", "GLOBAL_QUOTE").getId()).isEqualTo(d.getId());

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> owners = (List<Map<String, Object>>) view.queues(tenant).get("owners");
        assertThat(owners).filteredOn(q -> "alphavantage".equals(q.get("server"))).singleElement()
                .satisfies(q -> assertThat(((Map<?, ?>) q.get("byWhy")).get("inputs")).isEqualTo(1));
        Map<String, Object> card = view.draft(tenant, d.getId()).orElseThrow();
        assertThat(card).containsEntry("why", "inputs").containsEntry("looser", List.of("inputs"));
        assertThat(view.drafts(tenant, "MCP", "alphavantage")).filteredOn(m -> d.getId().toString().equals(m.get("id")))
                .singleElement().satisfies(m -> assertThat(m).containsEntry("why", "inputs")
                        .containsEntry("bulkReady", false));

        SetupReviewService.Review many = reviews.approveMany(tenant, List.of(d.getId()),
                "Format and range inputs only shape the answer.", "gw-admin", "sub-1", Instant.now());
        assertThat(many.body()).containsEntry("approved", 0);
        assertThat(many.body().get("results").toString()).contains(SetupReviewService.INPUTS_ON_ITS_OWN);

        // Rejected, the version is held back; put back for review, it is drafted for its inputs again.
        assertThat(reviews.reject(tenant, d.getId(), "Not these roles yet, ask the data team.", "gw-admin", "sub-1",
                Instant.now()).status()).isEqualTo(SetupReviewService.Status.DONE);
        SetupService.Result held = setup.reconcile(tenant, "MCP", "alphavantage", Instant.now());
        assertThat(held.rejected()).isEqualTo(1);
        assertThat(held.drafted()).isZero();
        assertThat(reviews.reopen(tenant, d.getId(), "gw-admin", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.DONE);
        IntentLabelDraftEntity back = draft(tenant, "alphavantage", "GLOBAL_QUOTE");
        assertThat(back.getWhy()).isEqualTo(SetupService.INPUTS);

        SetupReviewService.Review asked = reviews.approve(tenant, back.getId(),
                new SetupReviewService.ApproveRequest(null, before.version(), null), "gw-admin", "sub-1", Instant.now());
        assertThat(asked.status()).isEqualTo(SetupReviewService.Status.NEEDS_INPUT);
        assertThat(asked.message()).isEqualTo("Approving this is looser than the label in force on what its other "
                + "inputs are for. Say why in 10 to 500 characters.");
        SetupReviewService.Review ok = reviews.approve(tenant, back.getId(),
                new SetupReviewService.ApproveRequest(null, before.version(),
                        "Format and range inputs only shape the answer."), "gw-admin", "sub-1", Instant.now());
        assertThat(ok.status()).isEqualTo(SetupReviewService.Status.DONE);
        StoredLabel after = label(tenant, "alphavantage", "GLOBAL_QUOTE");
        assertThat(after.label().inputs()).containsEntry("datatype", LabelRole.IGNORABLE)
                .containsEntry("entitlement", LabelRole.SCOPE).containsEntry("return_full_data", LabelRole.IGNORABLE);
        assertThat(after.label().uncovered(Map.of("symbol", "MSFT", "datatype", "csv", "return_full_data", true)))
                .isEmpty();
        assertThat(after.label().uncovered(Map.of("symbol", "MSFT", "entitlement", "delayed")))
                .as("build order step 84: the tool lists no values for its scope and none were approved, so a value "
                        + "the request didn't name asks")
                .containsExactly("entitlement");
        assertThat(after.label().uncovered(Map.of("symbol", "MSFT", "entitlement", "delayed"), List.of("delayed")))
                .as("one the request names passes").isEmpty();
        assertThat(labelRows.findById(before.id()).orElseThrow().getInputRoles()).isNotNull();
        SetupService.Result done = setup.reconcile(tenant, "MCP", "alphavantage", Instant.now());
        assertThat(done.drafted()).isZero();
        assertThat(open(tenant)).noneMatch(x -> "GLOBAL_QUOTE".equals(x.getUpstreamKey()));
    }

    @Test
    void approvingADraftAsDraftedWritesALabelTheChecksUseWithWhoWroteAndWhoApprovedIt() {
        String tenant = tenant();
        keepFinance(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity d = draft(tenant, "alphavantage", "GLOBAL_QUOTE");

        Map<String, Object> shown = view.draft(tenant, d.getId()).orElseThrow();
        assertThat(shown.get("inForceVersion")).isNull();
        assertThat(shown.get("problems")).isEqualTo(List.of());
        assertThat(shown.get("reasonNeeded")).isEqualTo(false);
        assertThat(shown.get("inputs")).asInstanceOf(LIST).isNotEmpty()
                .contains(Map.of("name", "symbol", "required", true));
        assertThat(store.deciding(tenant).byName(CapabilityType.TOOL, "alphavantage_GLOBAL_QUOTE"))
                .as("a draft decides nothing").isEmpty();

        SetupReviewService.Review r = reviews.approve(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(null, null, null), "gw-admin", "sub-1", Instant.now());
        assertThat(r.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(r.body()).containsEntry("closedWhy", "APPROVED");

        StoredLabel label = label(tenant, "alphavantage", "GLOBAL_QUOTE");
        assertThat(label.status()).isEqualTo(LabelStatus.APPROVED);
        assertThat(label.version()).isEqualTo(1);
        assertThat(label.pin()).isEqualTo(d.getPin());
        assertThat(label.endpointS256()).isEqualTo("e-alphavantage");
        assertThat(label.approvedBy()).isEqualTo("gw-admin");
        assertThat(label.source()).isEqualTo(LabelPack.REVIEWED_DRAFT + d.getId());
        assertThat(LabelPack.displayName(label.source())).isEqualTo("Intent setup review");
        assertThat(label.label().targetArg()).isEqualTo("symbol");
        assertThat(store.deciding(tenant).byName(CapabilityType.TOOL, "alphavantage_GLOBAL_QUOTE"))
                .as("the approved label decides at once").hasSize(1);
        assertThat(store.history(tenant, label.id()))
                .extracting(IntentReviewEventEntity::getEventType, IntentReviewEventEntity::getActor,
                        IntentReviewEventEntity::getActorKind)
                .containsExactly(org.assertj.core.groups.Tuple.tuple(LabelStore.DRAFTED,
                                SetupReviewService.DRAFTER, LabelStore.SYSTEM),
                        org.assertj.core.groups.Tuple.tuple(LabelStore.APPROVED, "gw-admin", LabelStore.ADMIN));

        IntentLabelDraftEntity closed = drafts.findById(d.getId()).orElseThrow();
        assertThat(closed.getStatus()).isEqualTo(IntentLabelDraftEntity.CLOSED);
        assertThat(closed.getOpenSlot()).isNull();
        assertThat(closed.getClosedWhy()).isEqualTo(SetupService.APPROVED);
        assertThat(closed.getReviewedBy()).isEqualTo("gw-admin");
        assertThat(closed.getReviewedBySub()).isEqualTo("sub-1");
        assertThat(closed.getReviewedLabelId()).isEqualTo(label.id());
        assertThat(closed.getReviewedLabelVersion()).isEqualTo(1);
        assertThat(view.draft(tenant, d.getId()).orElseThrow().get("review")).asInstanceOf(MAP)
                .containsEntry("outcome", "approved").containsEntry("by", "gw-admin");

        // Reviewed now: no new draft, and the queue says so.
        SetupService.Result again = setup.reconcile(tenant, null, null, Instant.now());
        assertThat(again.drafted()).isZero();
        assertThat(view.queues(tenant).get("totals")).asInstanceOf(MAP)
                .containsEntry("reviewed", 1).containsEntry("open", 15);

        // The same draft again: already reviewed.
        SetupReviewService.Review twice = reviews.approve(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(null, 1, null), "gw-admin", "sub-1", Instant.now());
        assertThat(twice.status()).isEqualTo(SetupReviewService.Status.CONFLICT);
        assertThat(twice.message()).isEqualTo(SetupReviewService.ALREADY_CLOSED);
    }

    @Test
    void approvingAChangedToolsDraftThatLoosensTheLabelInForceNeedsAReasonAndTheVersionSeen() {
        String tenant = tenant();
        keepFinance(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        devSeed.seed(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        StoredLabel before = label(tenant, "broker", "place_order");

        keep(tenant, "broker", changed("broker", "place_order"));
        upkeep.upkeep(tenant);
        setup.reconcile(tenant, "MCP", "broker", Instant.now());
        IntentLabelDraftEntity d = draft(tenant, "broker", "place_order");
        assertThat(d.getWhy()).isEqualTo("CHANGED");
        Map<String, Object> shown = view.draft(tenant, d.getId()).orElseThrow();
        assertThat(shown.get("inForceVersion")).isEqualTo(before.version());
        assertThat(shown.get("reasonNeeded")).isEqualTo(true);
        // Drafted from its own words alone, the changed order names no input it acts on: it can't be approved as it
        // stands, only edited.
        assertThat(shown.get("problems")).isEqualTo(List.of(
                "A tool that changes something must name the input it acts on."));
        SetupReviewService.Review asDrafted = reviews.approve(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(null, before.version(), REASON), "gw-admin", "sub-1",
                Instant.now());
        assertThat(asDrafted.message()).isEqualTo(SetupReviewService.PROBLEMS);

        // Edited to act on the symbol at medium risk: looser than the label in force (high) and than the draft (no
        // input, so every call held).
        SetupReviewService.LabelInput edit = new SetupReviewService.LabelInput("write", "symbol", false, "side",
                "quantity", null, false, "medium", null);
        SetupReviewService.Review needs = reviews.approve(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(edit, before.version(), null), "gw-admin", "sub-1",
                Instant.now());
        assertThat(needs.status()).as(String.valueOf(needs.body())).isEqualTo(SetupReviewService.Status.NEEDS_INPUT);
        assertThat(needs.message()).startsWith("Approving this is looser than the label in force on its risk, and "
                + "your changes are looser than the draft on ").endsWith(". Say why in 10 to 500 characters.");
        assertThat(needs.body()).containsEntry("looserThanInForce", List.of("risk"))
                .containsEntry("reasonNeeded", true);
        assertThat(needs.body().get("looserThanDraft")).asInstanceOf(LIST).contains("target");

        SetupReviewService.Review shortReason = reviews.approve(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(edit, before.version(), "too short"), "gw-admin", "sub-1",
                Instant.now());
        assertThat(shortReason.status()).isEqualTo(SetupReviewService.Status.BAD_REQUEST);

        SetupReviewService.Review wrongVersion = reviews.approve(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(edit, before.version() + 1, REASON), "gw-admin", "sub-1",
                Instant.now());
        assertThat(wrongVersion.status()).isEqualTo(SetupReviewService.Status.CONFLICT);
        assertThat(wrongVersion.message()).isEqualTo(SetupReviewService.LABEL_CHANGED);
        SetupReviewService.Review sawNone = reviews.approve(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(edit, null, REASON), "gw-admin", "sub-1", Instant.now());
        assertThat(sawNone.message()).isEqualTo(SetupReviewService.LABEL_CHANGED);
        assertThat(label(tenant, "broker", "place_order").version()).as("nothing was written").isEqualTo(
                before.version());

        SetupReviewService.Review ok = reviews.approve(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(edit, before.version(), "  " + REASON + "  "), "gw-admin",
                "sub-1", Instant.now());
        assertThat(ok.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(ok.body()).containsEntry("closedWhy", "EDITED");
        StoredLabel after = label(tenant, "broker", "place_order");
        assertThat(after.id()).isEqualTo(before.id());
        assertThat(after.version()).isEqualTo(before.version() + 1);
        assertThat(after.status()).isEqualTo(LabelStatus.APPROVED);
        assertThat(after.pin()).isEqualTo(d.getPin()).isNotEqualTo(before.pin());
        List<IntentReviewEventEntity> history = store.history(tenant, after.id());
        IntentReviewEventEntity edited = history.get(history.size() - 2);
        IntentReviewEventEntity approved = history.get(history.size() - 1);
        assertThat(edited.getEventType()).isEqualTo(LabelStore.EDITED);
        assertThat(edited.getFromStatus()).isEqualTo("STALE");
        assertThat(edited.getActor()).as("the admin wrote the content they changed").isEqualTo("gw-admin");
        assertThat(edited.getActorKind()).isEqualTo(LabelStore.ADMIN);
        assertThat(after.label().targetArg()).isEqualTo("symbol");
        assertThat(after.riskTier().name()).isEqualTo("MEDIUM");
        assertThat(approved.getEventType()).isEqualTo(LabelStore.APPROVED);
        assertThat(approved.getActor()).isEqualTo("gw-admin");
        assertThat(approved.getReason()).isEqualTo(REASON);
        IntentLabelDraftEntity closed = drafts.findById(d.getId()).orElseThrow();
        assertThat(closed.getReviewReason()).isEqualTo(REASON);
        assertThat(closed.getReviewedLabelVersion()).isEqualTo(after.version());

        // Closed, the draft can't be approved: what kept it from being approved as drafted is no longer shown,
        // nothing needs a reason, and it says it is closed.
        Map<String, Object> closedView = view.draft(tenant, d.getId()).orElseThrow();
        assertThat(closedView.get("status")).isEqualTo("CLOSED");
        assertThat(closedView.get("looser")).isEqualTo(List.of());
        assertThat(closedView.get("problems")).isEqualTo(List.of());
        assertThat(closedView.get("reasonNeeded")).isEqualTo(false);
        assertThat(closedView.get("note")).isEqualTo("This draft is closed and decides nothing. What decides for it "
                + "now is the label in force, if it has one.");
    }

    @Test
    void anEditIsCheckedAgainstTheToolsOwnInputsAndNeedsAReasonWhereItLetsMoreThroughThanTheDraft() {
        String tenant = tenant();
        keep(tenant, "ops-tools", declarations("broker"));
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity d = draft(tenant, "ops-tools", "place_order");
        assertThat(d.getEffect()).isEqualTo("WRITE");

        SetupReviewService.LabelInput noTarget = new SetupReviewService.LabelInput("write", null, false, "side",
                "quantity", null, false, "high", null);
        SetupReviewService.Review r = reviews.approve(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(noTarget, null, REASON), "gw-admin", "sub-1", Instant.now());
        assertThat(r.status()).isEqualTo(SetupReviewService.Status.NEEDS_INPUT);
        assertThat(r.message()).isEqualTo(SetupReviewService.PROBLEMS);
        assertThat(r.body().get("problems")).asInstanceOf(LIST)
                .containsExactly("A tool that changes something must name the input it acts on.");

        SetupReviewService.LabelInput notItsInput = new SetupReviewService.LabelInput("write", "account", false,
                "side", "quantity", null, false, "high", null);
        assertThat(reviews.approve(tenant, d.getId(), new SetupReviewService.ApproveRequest(notItsInput, null,
                REASON), "gw-admin", "sub-1", Instant.now()).body().get("problems")).asInstanceOf(LIST)
                .containsExactly("'account' isn't one of its inputs.");

        SetupReviewService.LabelInput unknownWord = new SetupReviewService.LabelInput("delete", "symbol", false,
                null, null, null, false, "high", null);
        assertThat(reviews.approve(tenant, d.getId(), new SetupReviewService.ApproveRequest(unknownWord, null,
                REASON), "gw-admin", "sub-1", Instant.now()).body().get("problems")).asInstanceOf(LIST)
                .containsExactly("Choose what it does: reads only, changes something, or sends something.");

        // Calling it a read lets through what the draft would hold: a check says so and writes nothing.
        SetupReviewService.LabelInput asRead = new SetupReviewService.LabelInput("read", "symbol", false, null, null,
                null, false, "none", null);
        SetupReviewService.Review checked = reviews.check(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(asRead, null, null));
        assertThat(checked.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(checked.body()).containsEntry("edited", true).containsEntry("reasonNeeded", true)
                .containsEntry("looserThanDraft", List.of("effect", "risk"))
                .containsEntry("looserText", "Your changes are looser than the draft on what it does and its risk.");
        assertThat(store.all(tenant)).isEmpty();
        assertThat(reviews.approve(tenant, d.getId(), new SetupReviewService.ApproveRequest(asRead, null, null),
                "gw-admin", "sub-1", Instant.now()).status()).isEqualTo(SetupReviewService.Status.NEEDS_INPUT);

        // An admin may mark a change low risk, with a reason; the label is theirs from the start.
        SetupReviewService.LabelInput low = new SetupReviewService.LabelInput("write", "symbol", false, "side",
                "quantity", null, false, "low", "Paper orders only.");
        SetupReviewService.Review ok = reviews.approve(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(low, null, REASON), "gw-admin", "sub-1", Instant.now());
        assertThat(ok.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(ok.body()).containsEntry("closedWhy", "EDITED");
        StoredLabel label = label(tenant, "ops-tools", "place_order");
        assertThat(label.riskTier().name()).isEqualTo("LOW");
        assertThat(label.label().note()).isEqualTo("Paper orders only.");
        assertThat(store.history(tenant, label.id()))
                .extracting(IntentReviewEventEntity::getEventType, IntentReviewEventEntity::getActorKind)
                .containsExactly(org.assertj.core.groups.Tuple.tuple(LabelStore.DRAFTED, LabelStore.ADMIN),
                        org.assertj.core.groups.Tuple.tuple(LabelStore.APPROVED, LabelStore.ADMIN));
    }

    @Test
    void aRejectedDraftHoldsItsVersionBackUntilPutBackForReviewOrTheToolChanges() {
        String tenant = tenant();
        keep(tenant, "broker", declarations("broker"));
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity d = draft(tenant, "broker", "market_data");

        assertThat(reviews.reject(tenant, d.getId(), "short", "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.BAD_REQUEST);
        SetupReviewService.Review r = reviews.reject(tenant, d.getId(), "Its inputs aren't what it says.",
                "gw-admin", "sub-1", Instant.now());
        assertThat(r.status()).isEqualTo(SetupReviewService.Status.DONE);
        IntentLabelDraftEntity rejected = drafts.findById(d.getId()).orElseThrow();
        assertThat(rejected.getClosedWhy()).isEqualTo(SetupService.REJECTED);
        assertThat(rejected.getReviewReason()).isEqualTo("Its inputs aren't what it says.");
        assertThat(store.all(tenant)).as("a rejection changes no label").isEmpty();

        SetupService.Result held = setup.reconcile(tenant, null, null, Instant.now());
        assertThat(held.rejected()).isEqualTo(1);
        assertThat(held.drafted()).isZero();
        assertThat(open(tenant)).hasSize(3);
        assertThat(view.queues(tenant).get("totals")).asInstanceOf(MAP).containsEntry("rejected", 1)
                .containsEntry("open", 3);
        List<Map<String, Object>> list = view.rejected(tenant, "MCP", "broker");
        assertThat(list).hasSize(1);
        assertThat(list.get(0).get("review")).asInstanceOf(MAP).containsEntry("outcome", "rejected")
                .containsEntry("by", "gw-admin");
        assertThat(view.draft(tenant, d.getId()).orElseThrow().get("canReopen")).isEqualTo(true);

        SetupReviewService.Review back = reviews.reopen(tenant, d.getId(), "gw-admin", Instant.now());
        assertThat(back.status()).isEqualTo(SetupReviewService.Status.DONE);
        IntentLabelDraftEntity reopened = draft(tenant, "broker", "market_data");
        assertThat(back.body()).containsEntry("open", reopened.getId().toString());
        assertThat(reopened.getPin()).isEqualTo(d.getPin());
        assertThat(drafts.findById(d.getId()).orElseThrow().getReopenedBy()).isEqualTo("gw-admin");
        assertThat(view.rejected(tenant, "MCP", "broker")).isEmpty();
        assertThat(reviews.reopen(tenant, d.getId(), "gw-admin", Instant.now()).message())
                .isEqualTo(SetupReviewService.NOT_REJECTED);

        // Rejected again, then the tool changes: the rejection held only that version.
        reviews.reject(tenant, reopened.getId(), null, "gw-admin", "sub-1", Instant.now());
        keep(tenant, "broker", changed("broker", "market_data"));
        SetupService.Result changedRun = setup.reconcile(tenant, "MCP", "broker", Instant.now());
        assertThat(changedRun.drafted()).isEqualTo(1);
        assertThat(draft(tenant, "broker", "market_data").getPin()).isNotEqualTo(d.getPin());
        assertThat(view.rejected(tenant, "MCP", "broker")).as("no longer holding anything back").isEmpty();
    }

    @Test
    void approvingManyTakesOnlySureReadsAndSaysWhyForEveryOtherDraft() {
        String tenant = tenant();
        keepFinance(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        assertThat(open(tenant)).as("what the servers write alone makes no draft sure").noneMatch(
                SetupReviewService::bulkCandidate);
        // The finance setup file, imported: written for these exact versions, it makes the drafts that agree sure.
        assertThat(transfer.importFile(tenant, read("intent/packs/finance/labels.json")
                .getBytes(StandardCharsets.UTF_8), Instant.now()).refusal()).isNull();
        List<IntentLabelDraftEntity> all = open(tenant);
        List<UUID> ids = all.stream().map(IntentLabelDraftEntity::getId).toList();
        long sure = all.stream().filter(SetupReviewService::bulkCandidate).count();
        assertThat(sure).isGreaterThanOrEqualTo(8);
        // The pack's four skills hand work to another agent: never approved together with others (build order step 39).
        assertThat(all).filteredOn(d -> "HANDOVER".equals(d.getEffect())).hasSize(4)
                .noneMatch(SetupReviewService::bulkCandidate);
        List<Map<String, Object>> rows = view.drafts(tenant, "MCP", "broker");
        assertThat(rows).filteredOn(m -> "place_order".equals(m.get("name")))
                .allSatisfy(m -> assertThat(m.get("bulkReady")).isEqualTo(false));

        SetupReviewService.Review r = reviews.approveMany(tenant, ids, null, "gw-admin", "sub-1", Instant.now());
        assertThat(r.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(r.body()).containsEntry("approved", (int) sure).containsEntry("skipped", ids.size() - (int) sure);
        assertThat(store.all(tenant)).hasSize((int) sure).allSatisfy(l -> {
            assertThat(l.label().effect().name()).isEqualTo("READ");
            assertThat(l.status()).isEqualTo(LabelStatus.APPROVED);
        });
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> results = (List<Map<String, Object>>) r.body().get("results");
        IntentLabelDraftEntity order = all.stream().filter(d -> d.getUpstreamKey().equals("place_order"))
                .findFirst().orElseThrow();
        assertThat(results).filteredOn(m -> order.getId().toString().equals(m.get("draft"))).singleElement()
                .satisfies(m -> assertThat(m).containsEntry("approved", false).containsEntry("why",
                        "Only tools that only read can be approved together. Review it on its own."));

        assertThat(reviews.approveMany(tenant, List.of(), null, "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.BAD_REQUEST);
        List<UUID> tooMany = new ArrayList<>();
        for (int i = 0; i <= SetupReviewService.MAX_BULK; i++) {
            tooMany.add(UUID.randomUUID());
        }
        assertThat(reviews.approveMany(tenant, tooMany, null, "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.BAD_REQUEST);
        assertThat(reviews.approveMany(tenant, ids, "short", "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.BAD_REQUEST);
    }

    @Test
    void approvingManySkipsADraftThatWouldLoosenTheLabelInForce() {
        String tenant = tenant();
        keepFinance(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        devSeed.seed(tenant);
        setup.reconcile(tenant, null, null, Instant.now());
        // A read the pack labels with an outside-content flag, changed so its new draft drops the flag.
        keep(tenant, "broker", changed("broker", "market_data"));
        upkeep.upkeep(tenant);
        setup.reconcile(tenant, "MCP", "broker", Instant.now());
        IntentLabelDraftEntity d = draft(tenant, "broker", "market_data");
        d.setConfidence("HIGH");
        d.setQuestionCount(0);
        d.setQuestionsJson("[]");
        d.setRiskTier("NONE");
        d.setEffect("READ");
        d.setTargetArg("ticker-that-is-not-the-labels");
        drafts.saveAndFlush(d);

        SetupReviewService.Review r = reviews.approveMany(tenant, List.of(d.getId()), REASON, "gw-admin", "sub-1",
                Instant.now());
        assertThat(r.body()).containsEntry("approved", 0);
        @SuppressWarnings("unchecked")
        Map<String, Object> row = ((List<Map<String, Object>>) r.body().get("results")).get(0);
        assertThat(row).containsEntry("why", SetupReviewService.BULK_LOOSENS);
        assertThat(drafts.findById(d.getId()).orElseThrow().getStatus()).isEqualTo(IntentLabelDraftEntity.OPEN);
    }

    @Test
    void aDraftWhoseToolChangedSinceCantBeApproved() {
        String tenant = tenant();
        keep(tenant, "broker", declarations("broker"));
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity d = draft(tenant, "broker", "market_data");
        keep(tenant, "broker", changed("broker", "market_data")); // kept, not drafted yet

        SetupReviewService.Review r = reviews.approve(tenant, d.getId(),
                new SetupReviewService.ApproveRequest(null, null, null), "gw-admin", "sub-1", Instant.now());
        assertThat(r.status()).isEqualTo(SetupReviewService.Status.CONFLICT);
        assertThat(r.message()).isEqualTo(SetupReviewService.OUT_OF_DATE);
        assertThat(store.all(tenant)).isEmpty();
    }

    @Test
    void twoAdminsApprovingOneDraftAtOnceLeaveOneLabelVersion() throws Exception {
        String tenant = tenant();
        keep(tenant, "broker", declarations("broker"));
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity d = draft(tenant, "broker", "send_report");
        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch go = new CountDownLatch(1);
        List<SetupReviewService.Review> outcomes = new ArrayList<>();
        try {
            List<Future<SetupReviewService.Review>> runs = new ArrayList<>();
            for (String admin : List.of("admin-a", "admin-b")) {
                Callable<SetupReviewService.Review> run = () -> {
                    go.await();
                    return reviews.approve(tenant, d.getId(), new SetupReviewService.ApproveRequest(null, null,
                            null), admin, "sub-" + admin, Instant.now());
                };
                runs.add(pool.submit(run));
            }
            go.countDown();
            for (Future<SetupReviewService.Review> f : runs) {
                outcomes.add(f.get());
            }
        } finally {
            pool.shutdownNow();
        }
        assertThat(outcomes).extracting(SetupReviewService.Review::status)
                .containsExactlyInAnyOrder(SetupReviewService.Status.DONE, SetupReviewService.Status.CONFLICT);
        StoredLabel label = label(tenant, "broker", "send_report");
        assertThat(label.version()).isEqualTo(1);
        assertThat(store.history(tenant, label.id())).hasSize(2);
    }

    @Test
    void oneTenantNeverReviewsAnothersDrafts() {
        String tenant = tenant();
        String other = tenant();
        keep(tenant, "broker", declarations("broker"));
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity d = draft(tenant, "broker", "market_data");

        SetupReviewService.ApproveRequest req = new SetupReviewService.ApproveRequest(null, null, null);
        assertThat(reviews.approve(other, d.getId(), req, "x", "y", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.NOT_FOUND);
        assertThat(reviews.check(other, d.getId(), req).status()).isEqualTo(SetupReviewService.Status.NOT_FOUND);
        assertThat(reviews.reject(other, d.getId(), null, "x", "y", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.NOT_FOUND);
        assertThat(reviews.reopen(other, d.getId(), "x", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.NOT_FOUND);
        assertThat(reviews.approveMany(other, List.of(d.getId()), null, "x", "y", Instant.now()).body())
                .containsEntry("approved", 0);
        assertThat(drafts.findById(d.getId()).orElseThrow().getStatus()).isEqualTo(IntentLabelDraftEntity.OPEN);
        assertThat(store.all(other)).isEmpty();
    }

    // ── Helpers ────────────────────────────────────────────────────────────────────────────────────────

    private List<IntentLabelDraftEntity> open(String tenant) {
        return drafts.findByWsTenantNameAndStatus(tenant, IntentLabelDraftEntity.OPEN);
    }

    private IntentLabelDraftEntity draft(String tenant, String owner, String key) {
        return open(tenant).stream().filter(d -> d.getOwnerName().equals(owner) && d.getUpstreamKey().equals(key))
                .findFirst().orElseThrow();
    }

    private StoredLabel label(String tenant, String owner, String key) {
        return store.all(tenant).stream().filter(l -> l.owner().equals(owner) && l.key().equals(key))
                .findFirst().orElseThrow();
    }

    private static String tenant() {
        return "review-db-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static String read(String path) {
        try (InputStream in = new ClassPathResource(path).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String declarations(String owner) {
        return read(SAVED.get(owner));
    }

    /** An owner's saved tool list with one tool's description changed. */
    private static String changed(String owner, String tool) {
        try {
            JsonNode tree = JSON.readTree(declarations(owner));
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
            keep(tenant, owner, declarations(owner));
        }
    }

    private void keep(String tenant, String owner, String saved) {
        String endpoint = "e-" + owner;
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
