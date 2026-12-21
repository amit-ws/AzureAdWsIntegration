package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.repository.Repository;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Each tenant's labels on a real PostgreSQL started from an empty database (engine M3, build order step 34): the
 * gateway starts with the labels' unique keys in place; the development setup installs the finance reference pack
 * only for tools and skills the tenant's gateway has kept, approves only those written for the exact version kept,
 * never touches a label written elsewhere, updates and retires its own, and a second run changes nothing; every
 * change is a new history entry, a draft is approved only once and only at its version, two changes at once never
 * both apply, and one tenant never reads or changes another's.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true",
        "ws.gateway.intent.labels.dev-seed=true"})
class LabelStoreDbTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    /** Where each owner's saved declaration is kept, and its protocol. */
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
    private LabelStore store;
    @Autowired
    private DevSeed devSeed;
    @Autowired
    private CapabilitySnapshotStore snapshotStore;
    @Autowired
    private IntentCapabilitySnapshotRepository snapshots;
    @Autowired
    private IntentLabelRepository labelRows;
    @Autowired
    private ToolLabelCatalog catalog;
    @Autowired
    private PlatformTransactionManager transactions;
    @Autowired
    private LabelUpkeep upkeep;
    @Autowired
    private IntentCapabilityDefinitionRepository definitionRepo;
    @Autowired
    private org.springframework.context.ApplicationEventPublisher publisher;

    private long sequence;

    @Test
    void theGatewayStartsWithTheLabelKeysAndTheDevelopmentSetupOn() {
        assertThat(labelRows.countLabelKeys()).isEqualTo(LabelStore.LABEL_KEYS).isEqualTo(2);
        store.checkKeys();
        assertThat(devSeed.isOn()).isTrue();
    }

    @Test
    void theFinancePackIsInstalledAndApprovedForTheExactVersionsKept() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());

        // The four skills' agents are marked as acting only through the gateway (build order step 39).
        assertThat(devSeed.seed(tenant)).isEqualTo(new DevSeed.Result(16, 16, 0, 0, 0, 4));

        List<StoredLabel> all = store.all(tenant);
        assertThat(all).hasSize(16);
        assertThat(all.stream().filter(l -> l.label().type() == CapabilityType.TOOL)).hasSize(12);
        assertThat(all).allSatisfy(l -> {
            assertThat(l.status()).isEqualTo(LabelStatus.APPROVED);
            assertThat(l.version()).isEqualTo(1);
            assertThat(l.source()).isEqualTo("pack:finance/4");
            assertThat(l.approvedBy()).isEqualTo(DevSeed.ACTOR);
            assertThat(l.approvedAt()).isNotNull();
            assertThat(l.reason()).contains("Finance reference pack").contains("approved automatically");
            List<IntentReviewEventEntity> history = store.history(tenant, l.id());
            assertThat(history).extracting(IntentReviewEventEntity::getEventType)
                    .containsExactly(LabelStore.DRAFTED, LabelStore.APPROVED);
            assertThat(history).extracting(IntentReviewEventEntity::getSeq).containsExactly(1, 2);
            assertThat(history).extracting(IntentReviewEventEntity::getActor)
                    .containsOnly(DevSeed.ACTOR);
            assertThat(history).extracting(IntentReviewEventEntity::getActorKind).containsOnly(LabelStore.SYSTEM);
            assertThat(history).extracting(IntentReviewEventEntity::getSeenPin).containsOnly(l.pin());
            assertThat(history.get(0).getFromStatus()).isNull();
            assertThat(history.get(0).getToStatus()).isEqualTo("DRAFT");
            assertThat(history.get(1).getFromStatus()).isEqualTo("DRAFT");
            assertThat(history.get(1).getToStatus()).isEqualTo("APPROVED");
            assertThat(history.get(1).getLabelJson()).contains("\"effect\"");
        });
        IntentLabelEntity quote = row(tenant, "alphavantage", "GLOBAL_QUOTE");
        assertThat(quote.getEndpointS256()).as("the address it was approved for").isEqualTo("e-alphavantage");
        assertThat(quote.getEndpointOrigin()).isEqualTo("https://alphavantage.example");

        LabelStore.TenantLabels deciding = store.deciding(tenant);
        assertThat(deciding.size()).isEqualTo(16);
        assertThat(deciding.byKey(CapabilityType.TOOL, "alphavantage", "GLOBAL_QUOTE")).isNotEmpty();
        assertThat(deciding.byKey(CapabilityType.SKILL, "news", "sentiment")).isNotEmpty();
        assertThat(deciding.byName(CapabilityType.TOOL, "broker_place_order")).isNotEmpty();
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "send_report")).isPresent();
    }

    @Test
    void aSecondRunChangesNothing() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        Map<UUID, Integer> historyBefore = historyCounts(tenant);

        assertThat(devSeed.seed(tenant)).isEqualTo(new DevSeed.Result(0, 0, 0, 0, 0));
        assertThat(historyCounts(tenant)).isEqualTo(historyBefore);
    }

    @Test
    void nothingIsInstalledForToolsTheGatewayHasNotKept() {
        String tenant = tenant();
        keep(tenant, "alphavantage", declarations("alphavantage", null));
        assertThat(devSeed.seed(tenant)).isEqualTo(new DevSeed.Result(8, 8, 0, 0, 0));
        assertThat(store.all(tenant)).extracting(StoredLabel::owner).containsOnly("alphavantage");

        keep(tenant, "broker", declarations("broker", null));
        assertThat(devSeed.seed(tenant)).isEqualTo(new DevSeed.Result(4, 4, 0, 0, 0));
        assertThat(store.all(tenant)).hasSize(12);
    }

    @Test
    void aToolKeptAtAnotherVersionIsDraftedAndNeverApprovedAutomatically() {
        String tenant = tenant();
        keepFinance(tenant, Map.of("broker", changed("place_order")));

        assertThat(devSeed.seed(tenant)).isEqualTo(new DevSeed.Result(16, 15, 0, 0, 1, 4));
        StoredLabel order = label(tenant, "broker", "place_order");
        assertThat(order.status()).isEqualTo(LabelStatus.DRAFT);
        assertThat(order.approvedBy()).isNull();
        assertThat(order.reason()).contains("another version").contains("needs a person's review");
        List<IntentReviewEventEntity> history = store.history(tenant, order.id());
        assertThat(history).extracting(IntentReviewEventEntity::getEventType).containsExactly(LabelStore.DRAFTED);
        assertThat(history.get(0).getSeenPin()).as("the version kept, not the one written for")
                .isNotEqualTo(order.pin()).isEqualTo(keptPin(tenant, "broker", "place_order"));
        assertThat(store.deciding(tenant).byKey(CapabilityType.TOOL, "broker", "place_order")).isEmpty();

        // Every later run leaves it waiting for a person.
        assertThat(devSeed.seed(tenant)).isEqualTo(new DevSeed.Result(0, 0, 0, 0, 1));
        assertThat(label(tenant, "broker", "place_order").status()).isEqualTo(LabelStatus.DRAFT);
    }

    @Test
    void aDraftForAnotherVersionIsUpdatedAndApprovedOnceThePackHasTheVersionKept() {
        String tenant = tenant();
        keepFinance(tenant, Map.of("broker", changed("place_order")));
        devSeed.seed(tenant);
        String kept = keptPin(tenant, "broker", "place_order");

        LabelPack newer = pack(packTree -> label(packTree, "broker_place_order").put("pin", kept));
        DevSeed.Result r = seedWith(newer, tenant);

        assertThat(r).isEqualTo(new DevSeed.Result(0, 0, 1, 0, 0));
        StoredLabel order = label(tenant, "broker", "place_order");
        assertThat(order.status()).isEqualTo(LabelStatus.APPROVED);
        assertThat(order.version()).isEqualTo(2);
        assertThat(order.pin()).isEqualTo(kept);
        assertThat(store.history(tenant, order.id())).extracting(IntentReviewEventEntity::getEventType)
                .containsExactly(LabelStore.DRAFTED, LabelStore.EDITED, LabelStore.APPROVED);
        assertThat(store.history(tenant, order.id())).extracting(IntentReviewEventEntity::getLabelVersion)
                .containsExactly(1, 2, 2);
    }

    @Test
    void aNewerPackLabelForTheVersionKeptReplacesTheOldOneWithoutAGap() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);

        LabelPack newer = pack(packTree -> label(packTree, "alphavantage_GLOBAL_QUOTE").put("note", "Reads one quote."));
        assertThat(seedWith(newer, tenant)).isEqualTo(new DevSeed.Result(0, 0, 1, 0, 0));

        StoredLabel quote = label(tenant, "alphavantage", "GLOBAL_QUOTE");
        assertThat(quote.status()).isEqualTo(LabelStatus.APPROVED);
        assertThat(quote.version()).isEqualTo(2);
        assertThat(quote.label().note()).isEqualTo("Reads one quote.");
        List<IntentReviewEventEntity> history = store.history(tenant, quote.id());
        assertThat(history).extracting(IntentReviewEventEntity::getEventType).containsExactly(LabelStore.DRAFTED,
                LabelStore.APPROVED, LabelStore.EDITED, LabelStore.APPROVED);
        assertThat(history.get(2).getFromStatus()).isEqualTo("APPROVED");
        assertThat(history.get(2).getLabelJson()).contains("Reads one quote.");
        assertThat(history.get(1).getLabelJson()).doesNotContain("Reads one quote.");
        // Only that one label changed.
        assertThat(store.all(tenant)).filteredOn(l -> l.version() == 2).hasSize(1);
        assertThat(seedWith(newer, tenant)).isEqualTo(new DevSeed.Result(0, 0, 0, 0, 0));
    }

    @Test
    void aNewerPackLabelForAnotherVersionLeavesTheApprovedLabelInForce() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        String otherVersion = keptPinOf("broker", changed("place_order"), "place_order");

        LabelPack newer = pack(packTree -> label(packTree, "broker_place_order").put("pin", otherVersion)
                .put("note", "A newer note for the next version."));
        assertThat(seedWith(newer, tenant)).isEqualTo(new DevSeed.Result(0, 0, 0, 0, 0));

        StoredLabel order = label(tenant, "broker", "place_order");
        assertThat(order.status()).isEqualTo(LabelStatus.APPROVED);
        assertThat(order.version()).isEqualTo(1);
        assertThat(order.label().note()).doesNotContain("newer note");
        assertThat(store.deciding(tenant).byKey(CapabilityType.TOOL, "broker", "place_order")).isNotEmpty();
    }

    @Test
    void aLabelDroppedFromThePackIsRetiredAndStaysRetired() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);

        LabelPack without = pack(packTree -> remove(packTree, "news.sentiment"));
        assertThat(seedWith(without, tenant)).isEqualTo(new DevSeed.Result(0, 0, 0, 1, 0));
        StoredLabel sentiment = label(tenant, "news", "sentiment");
        assertThat(sentiment.status()).isEqualTo(LabelStatus.RETIRED);
        assertThat(sentiment.reason()).isEqualTo("No longer in the Finance reference pack.");
        assertThat(store.deciding(tenant).byKey(CapabilityType.SKILL, "news", "sentiment")).isEmpty();
        assertThat(store.history(tenant, sentiment.id())).extracting(IntentReviewEventEntity::getEventType)
                .containsExactly(LabelStore.DRAFTED, LabelStore.APPROVED, LabelStore.RETIRED);

        // Back in the pack, a retired label stays retired: only a person brings it back.
        assertThat(devSeed.seed(tenant)).isEqualTo(new DevSeed.Result(0, 0, 0, 0, 0));
        assertThat(label(tenant, "news", "sentiment").status()).isEqualTo(LabelStatus.RETIRED);
    }

    @Test
    void aLabelWrittenElsewhereIsNeverTouched() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        LabelPack other = pack(packTree -> packTree.put("pack", "house"));
        LabelPack.PackLabel quote = packLabel(other, "alphavantage_GLOBAL_QUOTE");
        StoredLabel mine = store.draft(tenant, quote, other.source(), kept(tenant, "alphavantage", "GLOBAL_QUOTE"),
                "admin@acme.example", "Our own label.", Instant.now());

        assertThat(devSeed.seed(tenant)).isEqualTo(new DevSeed.Result(15, 15, 0, 0, 0, 4));
        StoredLabel after = label(tenant, "alphavantage", "GLOBAL_QUOTE");
        assertThat(after.id()).isEqualTo(mine.id());
        assertThat(after.status()).isEqualTo(LabelStatus.DRAFT);
        assertThat(after.source()).isEqualTo(other.source()).startsWith("pack:house/");
        assertThat(store.history(tenant, mine.id())).hasSize(1);
        // Nor retired, though it isn't in the finance pack's source.
        assertThat(seedWith(pack(packTree -> remove(packTree, "alphavantage_GLOBAL_QUOTE")), tenant).retired()).isZero();
    }

    @Test
    void theDevelopmentSetupOffWritesNothing() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        DevSeed off = new DevSeed(store, snapshots, LabelPack.load(LabelPack.FINANCE), false);
        assertThat(off.isOn()).isFalse();
        assertThat(off.seed(tenant)).isEqualTo(new DevSeed.Result(0, 0, 0, 0, 0));
        off.onChanged(new com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySnapshotChangedEvent(
                tenant, "MCP", "broker", UUID.randomUUID(), 4));
        assertThat(store.all(tenant)).isEmpty();
    }

    @Test
    void aDraftIsApprovedOnlyOnceAndOnlyAtItsVersion() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        LabelPack pack = LabelPack.load(LabelPack.FINANCE);
        StoredLabel draft = store.draft(tenant, packLabel(pack, "broker_send_report"), pack.source(),
                kept(tenant, "broker", "send_report"), "admin@acme.example", "Installed by hand.", Instant.now());
        assertThat(draft.version()).isEqualTo(1);
        assertThat(draft.status()).isEqualTo(LabelStatus.DRAFT);

        assertThat(store.approve(tenant, draft.id(), 2, "admin@acme.example", LabelStore.ADMIN, "Checked.", null,
                Instant.now())).as("an older or newer version").isFalse();
        assertThat(store.approve(tenant, draft.id(), 1, "admin@acme.example", LabelStore.ADMIN, "Checked.", null,
                Instant.now())).isTrue();
        assertThat(store.approve(tenant, draft.id(), 1, "admin@acme.example", LabelStore.ADMIN, "Again.", null,
                Instant.now())).as("approved already").isFalse();
        assertThat(store.retire(tenant, draft.id(), 1, "admin@acme.example", LabelStore.ADMIN, "Not used.", null,
                Instant.now())).isTrue();
        assertThat(store.revise(tenant, draft.id(), 1, packLabel(pack, "broker_send_report"), pack.source(), null,
                true, DevSeed.ACTOR, "Back?", Instant.now())).as("a retired label").isFalse();
        assertThat(store.retire(tenant, draft.id(), 1, "admin@acme.example", LabelStore.ADMIN, "Again.", null,
                Instant.now())).isFalse();

        List<IntentReviewEventEntity> history = store.history(tenant, draft.id());
        assertThat(history).extracting(IntentReviewEventEntity::getEventType)
                .containsExactly(LabelStore.DRAFTED, LabelStore.APPROVED, LabelStore.RETIRED);
        assertThat(history).extracting(IntentReviewEventEntity::getSeq).containsExactly(1, 2, 3);
        assertThat(history.get(1).getActor()).isEqualTo("admin@acme.example");
        assertThat(history.get(1).getActorKind()).isEqualTo(LabelStore.ADMIN);
        assertThat(history.get(1).getReason()).isEqualTo("Checked.");
    }

    @Test
    void twoApprovalsAtOnceNeverBothApply() throws Exception {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        LabelPack pack = LabelPack.load(LabelPack.FINANCE);
        for (int round = 0; round < 5; round++) {
            String name = pack.labels().get(round).label().name();
            LabelPack.PackLabel p = packLabel(pack, name);
            StoredLabel draft = store.draft(tenant, p, pack.source(), kept(tenant, p.owner(), p.key()), "a",
                    "Installed.", Instant.now());
            CountDownLatch go = new CountDownLatch(1);
            Callable<Boolean> approve = () -> {
                go.await();
                return store.approve(tenant, draft.id(), 1, "admin@acme.example", LabelStore.ADMIN, "Checked.",
                        null, Instant.now());
            };
            ExecutorService two = Executors.newFixedThreadPool(2);
            try {
                Future<Boolean> a = two.submit(approve);
                Future<Boolean> b = two.submit(approve);
                go.countDown();
                assertThat(List.of(a.get(), b.get())).as("round %d", round).containsOnlyOnce(true);
            } finally {
                two.shutdownNow();
            }
            assertThat(store.history(tenant, draft.id())).extracting(IntentReviewEventEntity::getEventType)
                    .containsExactly(LabelStore.DRAFTED, LabelStore.APPROVED);
        }
    }

    @Test
    void oneLabelPerToolOrSkill() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        LabelPack pack = LabelPack.load(LabelPack.FINANCE);
        LabelPack.PackLabel p = packLabel(pack, "advisor.analyze");
        store.draft(tenant, p, pack.source(), kept(tenant, "advisor", "analyze"), "a", "First.", Instant.now());
        assertThatThrownBy(() -> store.draft(tenant, p, pack.source(), kept(tenant, "advisor", "analyze"), "b",
                "Second.", Instant.now())).isInstanceOf(DataIntegrityViolationException.class);
        assertThat(store.all(tenant)).hasSize(1);
        // The same tool under another tenant is that tenant's own label.
        String other = tenant();
        keepFinance(other, Map.of());
        store.draft(other, p, pack.source(), kept(other, "advisor", "analyze"), "a", "First.", Instant.now());
        assertThat(store.all(other)).hasSize(1);
    }

    @Test
    void oneTenantNeverReadsOrChangesAnothersLabels() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        String other = tenant();
        StoredLabel quote = label(tenant, "alphavantage", "GLOBAL_QUOTE");

        assertThat(store.all(other)).isEmpty();
        assertThat(store.deciding(other).size()).isZero();
        assertThat(store.find(other, quote.id())).isEmpty();
        assertThat(store.history(other, quote.id())).isEmpty();
        assertThat(store.retire(other, quote.id(), 1, "x", LabelStore.ADMIN, "Not mine.", null, Instant.now()))
                .isFalse();
        assertThat(catalog.findByKey(other, CapabilityType.TOOL, "alphavantage", "GLOBAL_QUOTE")).isEmpty();
        assertThat(label(tenant, "alphavantage", "GLOBAL_QUOTE").status()).isEqualTo(LabelStatus.APPROVED);
    }

    @Test
    void theDecidingCopyFollowsEveryChangeAtOnce() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "alphavantage", "EARNINGS")).isPresent();
        StoredLabel earnings = label(tenant, "alphavantage", "EARNINGS");

        assertThat(store.retire(tenant, earnings.id(), 1, "admin@acme.example", LabelStore.ADMIN, "Not used.",
                null, Instant.now())).isTrue();
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "alphavantage", "EARNINGS")).isEmpty();
        assertThat(store.deciding(tenant).size()).isEqualTo(15);
    }

    @Test
    void theHistoryCanOnlyGrow() {
        List<String> methods = new ArrayList<>();
        for (Method m : IntentReviewEventRepository.class.getMethods()) {
            methods.add(m.getName());
        }
        assertThat(Repository.class.isAssignableFrom(IntentReviewEventRepository.class)).isTrue();
        assertThat(methods).containsExactlyInAnyOrder("save", "findByWsTenantNameAndLabelIdOrderBySeqAsc");
        assertThat(IntentReviewEventEntity.class.isAnnotationPresent(org.hibernate.annotations.Immutable.class))
                .isTrue();
        assertThat(Arrays.stream(IntentReviewEventEntity.class.getMethods()).map(Method::getName))
                .noneMatch(n -> n.startsWith("set"));
    }

    // ── helpers ─────────────────────────────────────────

    // ── One address and one version per label (build order step 35) ──────────────────────────────────

    @Test
    void aChangedToolsLabelIsFlaggedStaleKeepsDecidingAndIsApprovedAgainWhenTheToolIsBack() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        StoredLabel order = label(tenant, "broker", "place_order");
        assertThat(upkeep.upkeep(tenant)).as("every label matches what is kept").isEqualTo(new LabelUpkeep.Result(0, 0,
                0));

        keep(tenant, "broker", changed("place_order"));
        String changedPin = kept(tenant, "broker", "place_order").getPin();
        assertThat(changedPin).isNotEqualTo(order.pin());
        assertThat(upkeep.upkeep(tenant)).isEqualTo(new LabelUpkeep.Result(1, 0, 0));
        StoredLabel stale = label(tenant, "broker", "place_order");
        assertThat(stale.status()).isEqualTo(LabelStatus.STALE);
        assertThat(stale.id()).isEqualTo(order.id());
        assertThat(stale.version()).as("a flag, not a new version").isEqualTo(order.version());
        assertThat(stale.pin()).as("still the version it was approved for").isEqualTo(order.pin());
        assertThat(stale.approvedBy()).isEqualTo(order.approvedBy());
        assertThat(stale.approvedAt()).isEqualTo(order.approvedAt());
        assertThat(stale.reason()).as("the reason it was approved with stays; the flag's reason is in the history")
                .isEqualTo(order.reason());
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).as("flagged only")
                .hasValueSatisfying(l -> assertThat(l.id()).isEqualTo(order.id()));
        IntentReviewEventEntity wentStale = last(tenant, order.id());
        assertThat(wentStale.getEventType()).isEqualTo(LabelStore.WENT_STALE);
        assertThat(wentStale.getFromStatus()).isEqualTo("APPROVED");
        assertThat(wentStale.getToStatus()).isEqualTo("STALE");
        assertThat(wentStale.getActor()).isEqualTo(LabelUpkeep.ACTOR);
        assertThat(wentStale.getActorKind()).isEqualTo(LabelStore.SYSTEM);
        assertThat(wentStale.getSeenPin()).isEqualTo(changedPin);
        assertThat(wentStale.getLabelVersion()).isEqualTo(order.version());
        assertThat(wentStale.getReason()).as("a description-only change (build order step 41)")
                .startsWith("Only the wording of this tool changed after its label was approved (description)");
        assertThat(upkeep.upkeep(tenant)).as("nothing is flagged twice").isEqualTo(new LabelUpkeep.Result(0, 0, 0));
        assertThat(label(tenant, "broker", "send_report").status()).as("the other tools didn't change")
                .isEqualTo(LabelStatus.APPROVED);

        keep(tenant, "broker", declarations("broker", null));
        assertThat(upkeep.upkeep(tenant)).isEqualTo(new LabelUpkeep.Result(0, 1, 0));
        StoredLabel back = label(tenant, "broker", "place_order");
        assertThat(back.status()).isEqualTo(LabelStatus.APPROVED);
        assertThat(back.version()).isEqualTo(order.version());
        assertThat(back.approvedBy()).isEqualTo(order.approvedBy());
        assertThat(back.reason()).isEqualTo(order.reason());
        IntentReviewEventEntity matches = last(tenant, order.id());
        assertThat(matches.getEventType()).isEqualTo(LabelStore.MATCHES_AGAIN);
        assertThat(matches.getFromStatus()).isEqualTo("STALE");
        assertThat(matches.getToStatus()).isEqualTo("APPROVED");
        assertThat(matches.getReason()).startsWith("This tool is back to the version its label was approved for");
        assertThat(store.history(tenant, order.id()).stream().map(IntentReviewEventEntity::getSeq).toList())
                .isSorted().doesNotHaveDuplicates();
    }

    @Test
    void aToolChangedBeyondWordingStopsDecidingUntilItIsBackOrApprovedAgain() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        StoredLabel order = label(tenant, "broker", "place_order");

        keep(tenant, "broker", changed("place_order"));
        assertThat(upkeep.upkeep(tenant)).isEqualTo(new LabelUpkeep.Result(1, 0, 0));
        IntentLabelEntity wording = row(tenant, "broker", "place_order");
        assertThat(wording.getChangeKind()).as("wording only").isEqualTo("WORDING");
        assertThat(wording.getChangedParts()).isEqualTo("description");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).as("still decides")
                .isPresent();
        assertThat(catalog.changedByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isEmpty();
        assertThat(last(tenant, order.id()).getReason())
                .startsWith("Only the wording of this tool changed after its label was approved (description)");

        keep(tenant, "broker", withNewInput("place_order", true));
        assertThat(upkeep.upkeep(tenant)).isEqualTo(new LabelUpkeep.Result(1, 0, 0));
        IntentLabelEntity changedInputs = row(tenant, "broker", "place_order");
        assertThat(changedInputs.getStatus()).isEqualTo("STALE");
        assertThat(changedInputs.getChangeKind()).isEqualTo("CHANGED");
        assertThat(changedInputs.getChangedParts()).as("what isn't wording first, then the new wording")
                .isEqualTo("inputSchema,description");
        assertThat(label(tenant, "broker", "place_order").changeKind()).as("the labels list shows it")
                .isEqualTo("CHANGED");
        assertThat(label(tenant, "broker", "place_order").changedSinceApproval()).isTrue();
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order"))
                .as("a change beyond wording makes the tool unknown").isEmpty();
        assertThat(catalog.changedByKey(tenant, CapabilityType.TOOL, "broker", "place_order"))
                .as("and says it changed").isPresent();
        assertThat(catalog.deciding(tenant)).noneMatch(l -> l.id().equals(order.id()));
        assertThat(last(tenant, order.id()).getReason())
                .startsWith("This tool changed after its label was approved (inputs, description): the label no "
                        + "longer applies");
        assertThat(upkeep.upkeep(tenant)).as("nothing is flagged twice").isEqualTo(new LabelUpkeep.Result(0, 0, 0));
        assertThat(label(tenant, "broker", "send_report").status()).isEqualTo(LabelStatus.APPROVED);

        keep(tenant, "broker", changed("place_order"));
        assertThat(upkeep.upkeep(tenant)).isEqualTo(new LabelUpkeep.Result(1, 0, 0));
        assertThat(row(tenant, "broker", "place_order").getChangeKind()).isEqualTo("WORDING");
        assertThat(label(tenant, "broker", "place_order").changeKind()).isEqualTo("WORDING");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order"))
                .as("inputs back, wording still changed: decides, still flagged").isPresent();
        assertThat(last(tenant, order.id()).getReason()).startsWith("Only the wording of this tool changed");

        keep(tenant, "broker", withNewInput("place_order", false));
        upkeep.upkeep(tenant);
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isEmpty();
        keep(tenant, "broker", declarations("broker", null));
        assertThat(upkeep.upkeep(tenant)).isEqualTo(new LabelUpkeep.Result(0, 1, 0));
        IntentLabelEntity back = row(tenant, "broker", "place_order");
        assertThat(back.getStatus()).isEqualTo("APPROVED");
        assertThat(back.getChangeKind()).isNull();
        assertThat(back.getChangedParts()).isNull();
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isPresent();
        assertThat(catalog.changedByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isEmpty();
    }

    @Test
    void aToolThatOnlyGainedAnOptionalInputKeepsDecidingAndSaysSoUntilItIsBack() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        StoredLabel order = label(tenant, "broker", "place_order");

        keep(tenant, "broker", withNewInput("place_order", true, false));
        assertThat(upkeep.upkeep(tenant)).isEqualTo(new LabelUpkeep.Result(1, 0, 0));
        IntentLabelEntity added = row(tenant, "broker", "place_order");
        assertThat(added.getStatus()).isEqualTo("STALE");
        assertThat(added.getChangeKind()).isEqualTo("INPUT_ADDED");
        assertThat(added.getChangedParts()).isEqualTo("inputSchema,description");
        StoredLabel now = label(tenant, "broker", "place_order");
        assertThat(now.changeKind()).isEqualTo("INPUT_ADDED");
        assertThat(now.decides()).isTrue();
        assertThat(now.changedSinceApproval()).isFalse();
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order"))
                .as("a tool that only gained an optional input still decides").isPresent();
        assertThat(catalog.changedByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isEmpty();
        assertThat(catalog.deciding(tenant)).anyMatch(l -> l.id().equals(order.id()));
        assertThat(now.label().uncovered(Map.of("symbol", "MSFT", "side", "BUY", "quantity", 1))).isEmpty();
        assertThat(now.label().uncovered(Map.of("symbol", "MSFT", "note", "x"))).containsExactly("note");
        assertThat(last(tenant, order.id()).getReason()).isEqualTo("This tool gained inputs after its label was "
                + "approved (note), which a call may leave out. The label still applies to calls that leave them "
                + "out; a call that uses one asks the person until someone approves the tool again.");
        assertThat(upkeep.upkeep(tenant)).as("nothing is flagged twice").isEqualTo(new LabelUpkeep.Result(0, 0, 0));

        keep(tenant, "broker", declarations("broker", null));
        assertThat(upkeep.upkeep(tenant)).isEqualTo(new LabelUpkeep.Result(0, 1, 0));
        assertThat(row(tenant, "broker", "place_order").getStatus()).isEqualTo("APPROVED");
        assertThat(row(tenant, "broker", "place_order").getChangeKind()).isNull();
    }

    @Test
    void aToolWhoseHintsChangedCountsAsUnknownButItsTitleAloneIsWording() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        keep(tenant, "broker", withAnnotation("place_order", "title", "Place an order"));
        upkeep.upkeep(tenant);
        assertThat(row(tenant, "broker", "place_order").getChangeKind()).as("a display title is wording")
                .isEqualTo("WORDING");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isPresent();

        keep(tenant, "broker", withAnnotation("place_order", "readOnlyHint", true));
        upkeep.upkeep(tenant);
        IntentLabelEntity hint = row(tenant, "broker", "place_order");
        assertThat(hint.getChangeKind()).as("a hint is a claim, not wording").isEqualTo("CHANGED");
        assertThat(hint.getChangedParts()).isEqualTo("annotations");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isEmpty();
        assertThat(last(tenant, hint.getId()).getReason()).contains("(hints)");
    }

    @Test
    void whenTheVersionsCantBeComparedTheChangedToolCountsAsUnknown() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        keep(tenant, "broker", changed("place_order"));
        IntentCapabilityDefinitionRepository broken = org.mockito.Mockito.mock(
                IntentCapabilityDefinitionRepository.class);
        org.mockito.Mockito.when(broken.findBySnapshotIdOrderByFirstSeenAtAsc(org.mockito.ArgumentMatchers.any()))
                .thenThrow(new IllegalStateException("connection refused"));
        assertThat(new LabelUpkeep(store, snapshots, broken, true).upkeep(tenant))
                .isEqualTo(new LabelUpkeep.Result(1, 0, 0));
        assertThat(row(tenant, "broker", "place_order").getChangeKind()).isEqualTo("UNCLEAR");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isEmpty();
        assertThat(catalog.changedByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isPresent();
        assertThat(last(tenant, row(tenant, "broker", "place_order").getId()).getReason())
                .contains("the gateway can't tell how");
        assertThat(upkeep.upkeep(tenant)).as("compared again once it can be: wording only")
                .isEqualTo(new LabelUpkeep.Result(1, 0, 0));
        assertThat(row(tenant, "broker", "place_order").getChangeKind()).isEqualTo("WORDING");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isPresent();
    }

    @Test
    void whenAVersionIsNoLongerKeptTheChangedToolCountsAsUnknown() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        keep(tenant, "broker", changed("place_order"));
        String approvedPin = row(tenant, "broker", "place_order").getPin();
        // Neither version kept, then only the approved one: either way it can't be compared, so it counts as changed.
        IntentCapabilityDefinitionRepository none = org.mockito.Mockito.mock(IntentCapabilityDefinitionRepository.class);
        org.mockito.Mockito.when(none.findBySnapshotIdOrderByFirstSeenAtAsc(org.mockito.ArgumentMatchers.any()))
                .thenReturn(List.of());
        assertThat(new LabelUpkeep(store, snapshots, none, true).upkeep(tenant))
                .isEqualTo(new LabelUpkeep.Result(1, 0, 0));
        assertThat(row(tenant, "broker", "place_order").getChangeKind()).isEqualTo("UNCLEAR");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isEmpty();

        IntentCapabilityDefinitionRepository onlyApproved = org.mockito.Mockito.mock(
                IntentCapabilityDefinitionRepository.class);
        org.mockito.Mockito.when(onlyApproved.findBySnapshotIdOrderByFirstSeenAtAsc(
                org.mockito.ArgumentMatchers.any())).thenAnswer(inv -> definitionRepo
                .findBySnapshotIdOrderByFirstSeenAtAsc(inv.getArgument(0)).stream()
                .filter(d -> approvedPin.equals(d.getPin())).toList());
        new LabelUpkeep(store, snapshots, onlyApproved, true).upkeep(tenant);
        assertThat(row(tenant, "broker", "place_order").getChangeKind()).isEqualTo("UNCLEAR");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isEmpty();
        assertThat(catalog.changedByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isPresent();
    }

    @Test
    void aSkillWhoseInputModesChangedStopsDeciding() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        IntentLabelEntity before = labelRows.findAll().stream()
                .filter(r -> tenant.equals(r.getWsTenantName()) && "market-data".equals(r.getOwnerName())
                        && "SKILL".equals(r.getKind()) && "APPROVED".equals(r.getStatus()))
                .findFirst().orElse(null);
        org.junit.jupiter.api.Assumptions.assumeTrue(before != null, "the finance pack labels market-data's skill");
        keep(tenant, "market-data", withInputModes("market-data", before.getUpstreamKey()));
        upkeep.upkeep(tenant);
        IntentLabelEntity after = labelRows.findById(before.getId()).orElseThrow();
        assertThat(after.getStatus()).isEqualTo("STALE");
        assertThat(after.getChangeKind()).isEqualTo("CHANGED");
        assertThat(after.getChangedParts()).isEqualTo("inputModes");
        assertThat(catalog.findByKey(tenant, CapabilityType.SKILL, "market-data", before.getUpstreamKey())).isEmpty();
        assertThat(catalog.changedByKey(tenant, CapabilityType.SKILL, "market-data", before.getUpstreamKey()))
                .isPresent();
    }

    @Test
    void aToolKeptInANewerFormatKeepsItsApprovalWhenNothingItDeclaredBeforeChanged() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        StoredLabel order = label(tenant, "broker", "place_order");
        IntentCapabilitySnapshotEntity row = kept(tenant, "broker", "place_order");
        IntentCapabilityDefinitionEntity v1 = definitionRepo.findBySnapshotIdOrderByFirstSeenAtAsc(row.getId())
                .stream().filter(d -> d.getPin().equals(order.pin())).findFirst().orElseThrow();
        ObjectNode v2Text;
        try {
            v2Text = (ObjectNode) JSON.readTree(v1.getDefinitionText());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        v2Text.putArray("icons").addObject().put("src", "https://broker.example/icon.png");
        String v2Pin = "fmt2-" + UUID.randomUUID();
        new TransactionTemplate(transactions).executeWithoutResult(s -> {
            definitionRepo.save(IntentCapabilityDefinitionEntity.builder().id(UUID.randomUUID())
                    .snapshotId(row.getId()).pin(v2Pin).pinFormat("mcp.tool/2")
                    .declaredS256(com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins.s256(v2Pin))
                    .definitionText(v2Text.toString()).declaredText(v2Text.toString())
                    .firstSeenAt(java.time.LocalDateTime.now()).syncId(UUID.randomUUID()).build());
            IntentCapabilitySnapshotEntity r = snapshots.findById(row.getId()).orElseThrow();
            r.setPreviousPin(r.getPin());
            r.setPin(v2Pin);
            r.setPinFormat("mcp.tool/2");
            snapshots.save(r);
        });
        assertThat(upkeep.upkeep(tenant)).isEqualTo(new LabelUpkeep.Result(0, 0, 0, 1));
        StoredLabel after = label(tenant, "broker", "place_order");
        assertThat(after.status()).isEqualTo(LabelStatus.APPROVED);
        assertThat(after.pin()).isEqualTo(v2Pin);
        assertThat(after.pinFormat()).isEqualTo("mcp.tool/2");
        assertThat(after.version()).as("the label's content didn't change").isEqualTo(order.version());
        IntentReviewEventEntity carried = last(tenant, order.id());
        assertThat(carried.getEventType()).isEqualTo(LabelStore.FORMAT_UPGRADED);
        assertThat(carried.getReason()).contains("newer format (mcp.tool/2, before mcp.tool/1)")
                .contains("The newer format also keeps: icons.");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isPresent();
        assertThat(upkeep.upkeep(tenant)).as("carried once").isEqualTo(new LabelUpkeep.Result(0, 0, 0, 0));
    }

    @Test
    void theCheckRunsWhenAServersDeclarationsChangeAndNeverStopsTheListenersAfterIt() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        keep(tenant, "broker", changed("send_report"));
        publisher.publishEvent(new com.ws.wsAgenticSecurityGateway.capabilityRegistry.event
                .CapabilitySnapshotChangedEvent(tenant, "MCP", "broker", UUID.randomUUID(), 1));
        assertThat(label(tenant, "broker", "send_report").status()).isEqualTo(LabelStatus.STALE);

        IntentCapabilitySnapshotRepository broken = org.mockito.Mockito.mock(IntentCapabilitySnapshotRepository.class);
        org.mockito.Mockito.when(broken.findByWsTenantNameAndKindInAndStatus(org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any()))
                .thenThrow(new IllegalStateException("connection refused"));
        assertThat(new LabelUpkeep(store, broken, definitionRepo, true).upkeep(tenant)).as("a failed check changes nothing, never "
                + "throws").isEqualTo(new LabelUpkeep.Result(0, 0, 0));
        assertThat(new LabelUpkeep(store, snapshots, definitionRepo, false).upkeep(tenant)).as("off while setup is closed")
                .isEqualTo(new LabelUpkeep.Result(0, 0, 0));
        keep(tenant, "broker", declarations("broker", null));
        assertThat(new LabelUpkeep(store, snapshots, definitionRepo, false).upkeep(tenant)).isEqualTo(new LabelUpkeep.Result(0, 0, 0));
        assertThat(label(tenant, "broker", "send_report").status()).isEqualTo(LabelStatus.STALE);
    }

    @Test
    void aRenamedServerGetsDraftsPreFilledFromItsReviewedLabelsAndNoneOfThemApplies() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        StoredLabel order = label(tenant, "broker", "place_order");
        int brokerLabels = (int) store.all(tenant).stream().filter(l -> l.owner().equals("broker")).count();

        keepAs(tenant, "broker", "broker-renamed", declarations("broker", null), "e-broker");
        assertThat(upkeep.upkeep(tenant)).isEqualTo(new LabelUpkeep.Result(0, 0, brokerLabels));
        StoredLabel copy = label(tenant, "broker-renamed", "place_order");
        assertThat(copy.status()).isEqualTo(LabelStatus.DRAFT);
        assertThat(copy.version()).isEqualTo(1);
        assertThat(copy.id()).isNotEqualTo(order.id());
        assertThat(copy.source()).isEqualTo("copy:" + order.id());
        assertThat(copy.publicName()).isEqualTo("broker-renamed_place_order");
        assertThat(copy.label().effect()).isEqualTo(order.label().effect());
        assertThat(copy.label().sideArg()).isEqualTo(order.label().sideArg());
        assertThat(copy.label().quantityArg()).isEqualTo(order.label().quantityArg());
        assertThat(copy.riskTier()).isEqualTo(order.riskTier());
        assertThat(copy.pin()).isEqualTo(order.pin());
        assertThat(copy.endpointS256()).isEqualTo(order.endpointS256());
        assertThat(copy.approvedBy()).isNull();
        assertThat(copy.reason()).contains("earlier name 'broker'").contains("applies only once someone approves it");
        assertThat(row(tenant, "broker-renamed", "place_order").getLabelS256())
                .isEqualTo(CanonicalJson.s256(LabelPack.contentJson(copy.label(), copy.riskTier())));
        assertThat(store.history(tenant, copy.id())).singleElement().satisfies(e -> {
            assertThat(e.getEventType()).isEqualTo("DRAFTED");
            assertThat(e.getActor()).isEqualTo(LabelUpkeep.ACTOR);
        });
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker-renamed", "place_order"))
                .as("a draft decides nothing").isEmpty();
        assertThat(label(tenant, "broker", "place_order").status()).as("the earlier name's label is untouched")
                .isEqualTo(LabelStatus.APPROVED);
        assertThat(upkeep.upkeep(tenant)).as("copied once").isEqualTo(new LabelUpkeep.Result(0, 0, 0));

        // At another address, or for another version, nothing is pre-filled.
        keepAs(tenant, "broker", "broker-elsewhere", declarations("broker", null), "e-elsewhere");
        keepAs(tenant, "broker", "broker-changed", changed("place_order"), "e-broker");
        LabelUpkeep.Result r = upkeep.upkeep(tenant);
        assertThat(r.copied()).isEqualTo(brokerLabels - 1);
        assertThat(store.all(tenant)).noneMatch(l -> l.owner().equals("broker-elsewhere"));
        assertThat(store.all(tenant)).noneMatch(l -> l.owner().equals("broker-changed") && l.key().equals("place_order"));
        assertThat(label(tenant, "broker-changed", "send_report").status()).isEqualTo(LabelStatus.DRAFT);
    }

    @Test
    void aRepointedServerGoesBackToReviewAndItsLabelsApplyAgainOnlyIfItMovesBack() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        StoredLabel order = label(tenant, "broker", "place_order");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order")).isPresent();

        keepAs(tenant, "broker", "broker", declarations("broker", null), "e-moved");
        assertThat(kept(tenant, "broker", "place_order").getEndpointS256()).isEqualTo("e-moved");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order"))
                .as("a server at another address has no reviewed labels there").isEmpty();
        assertThat(catalog.find(tenant, CapabilityType.TOOL, "broker_place_order")).isEmpty();
        assertThat(upkeep.upkeep(tenant)).as("not flagged, not pre-filled from its own old address")
                .isEqualTo(new LabelUpkeep.Result(0, 0, 0));
        assertThat(store.all(tenant)).filteredOn(l -> l.owner().equals("broker") && l.key().equals("place_order"))
                .singleElement().satisfies(l -> assertThat(l.id()).isEqualTo(order.id()));

        // The development setup reviews the new address like any other: its own labels, its own history.
        devSeed.seed(tenant);
        List<StoredLabel> both = store.all(tenant).stream()
                .filter(l -> l.owner().equals("broker") && l.key().equals("place_order")).toList();
        assertThat(both).hasSize(2).extracting(StoredLabel::endpointS256).containsExactlyInAnyOrder("e-broker",
                "e-moved");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order"))
                .hasValueSatisfying(l -> assertThat(l.endpointS256()).isEqualTo("e-moved"));

        keepAs(tenant, "broker", "broker", declarations("broker", null), "e-broker");
        assertThat(catalog.findByKey(tenant, CapabilityType.TOOL, "broker", "place_order"))
                .hasValueSatisfying(l -> assertThat(l.id()).isEqualTo(order.id()));
        assertThat(store.revise(tenant, order.id(), order.version(), packLabel(LabelPack.load(LabelPack.FINANCE),
                "broker_place_order"), "pack:finance/1", kept(tenant, "broker", "place_order"), false, "a",
                "Same address.", Instant.now())).as("revised where it is").isTrue();
    }

    @Test
    void aLabelIsAlwaysWrittenForOneAddressAndNeverMovedToAnother() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        LabelPack pack = LabelPack.load(LabelPack.FINANCE);
        LabelPack.PackLabel quote = packLabel(pack, "alphavantage_GLOBAL_QUOTE");
        assertThatThrownBy(() -> store.draft(tenant, quote, pack.source(), null, "a", "No item.", Instant.now()))
                .isInstanceOf(IllegalArgumentException.class);
        IntentCapabilitySnapshotEntity noAddress = IntentCapabilitySnapshotEntity.builder().build();
        assertThatThrownBy(() -> store.draft(tenant, quote, pack.source(), noAddress, "a", "No address.",
                Instant.now())).isInstanceOf(IllegalArgumentException.class);
        StoredLabel draft = store.draft(tenant, quote, pack.source(), kept(tenant, "alphavantage", "GLOBAL_QUOTE"),
                "a", "Here.", Instant.now());
        assertThat(draft.endpointS256()).isEqualTo("e-alphavantage");
        assertThat(draft.endpointOrigin()).isEqualTo("https://alphavantage.example");

        keepAs(tenant, "alphavantage", "alphavantage", declarations("alphavantage", null), "e-other");
        assertThat(store.revise(tenant, draft.id(), draft.version(), quote, pack.source(),
                kept(tenant, "alphavantage", "GLOBAL_QUOTE"), true, "a", "Moved?", Instant.now()))
                .as("never moved to the server's new address").isFalse();
        assertThat(store.find(tenant, draft.id()).orElseThrow().version()).isEqualTo(1);
        assertThat(store.find(tenant, draft.id()).orElseThrow().endpointS256()).isEqualTo("e-alphavantage");

        // The same tool's label at the new address is a label of its own; at the same address, one only.
        StoredLabel there = store.draft(tenant, quote, pack.source(), kept(tenant, "alphavantage", "GLOBAL_QUOTE"),
                "a", "There.", Instant.now());
        assertThat(there.id()).isNotEqualTo(draft.id());
        assertThat(there.endpointS256()).isEqualTo("e-other");
        assertThatThrownBy(() -> store.draft(tenant, quote, pack.source(), kept(tenant, "alphavantage",
                "GLOBAL_QUOTE"), "a", "Again.", Instant.now())).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void aStatusFlipNeedsTheVersionShownAndTheStateItFlipsFrom() {
        String tenant = tenant();
        keepFinance(tenant, Map.of());
        devSeed.seed(tenant);
        StoredLabel quote = label(tenant, "alphavantage", "GLOBAL_QUOTE");
        Instant now = Instant.now();
        assertThat(store.markCurrent(tenant, quote.id(), quote.version(), "x", "r", quote.pin(), now))
                .as("approved already").isFalse();
        assertThat(store.markStale(tenant, quote.id(), quote.version() + 1, "x", "r", quote.pin(), now))
                .as("another version").isFalse();
        assertThat(store.markStale("someone-else", quote.id(), quote.version(), "x", "r", quote.pin(), now))
                .as("another tenant").isFalse();
        assertThat(store.markStale(tenant, quote.id(), quote.version(), "x", "r", quote.pin(), now)).isTrue();
        assertThat(store.markStale(tenant, quote.id(), quote.version(), "x", "r", quote.pin(), now))
                .as("stale already").isFalse();
        assertThat(store.deciding(tenant).byKey(CapabilityType.TOOL, "alphavantage", "GLOBAL_QUOTE"))
                .singleElement().satisfies(l -> assertThat(l.status()).isEqualTo(LabelStatus.STALE));
        assertThat(store.retire(tenant, quote.id(), quote.version(), "admin@acme.example", LabelStore.ADMIN,
                "Not used.", null, now)).isTrue();
        assertThat(store.markCurrent(tenant, quote.id(), quote.version(), "x", "r", quote.pin(), now))
                .as("retired").isFalse();
    }

    private IntentReviewEventEntity last(String tenant, UUID id) {
        List<IntentReviewEventEntity> history = store.history(tenant, id);
        return history.get(history.size() - 1);
    }

    /** Keeps one finance owner's declarations under another name or at another address. */
    private void keepAs(String tenant, String savedOwner, String owner, String saved, String endpoint) {
        List<DeclaredCapability> items = OfflinePins.pinsOf(owner, saved).items();
        boolean a2a = SAVED.get(savedOwner).contains("card-");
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
                endpoint, "https://" + endpoint.substring(2) + ".example", a2a ? null : "2025-06-18", null, null);
        new TransactionTemplate(transactions, new DefaultTransactionDefinition(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW)).executeWithoutResult(s ->
                snapshotStore.apply(event, Instant.now()));
        // What the gateway's change event does first, without the setup and check that follow it.
        store.onDeclarationsChanged(new com.ws.wsAgenticSecurityGateway.capabilityRegistry.event
                .CapabilitySnapshotChangedEvent(tenant, event.protocol(), owner, UUID.randomUUID(), 1));
    }

    private static String tenant() {
        return "labels-db-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static String read(String path) {
        try (InputStream in = new ClassPathResource(path).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** An owner's saved declaration, with one tool's description changed when {@code changedTool} is set. */
    private static String declarations(String owner, String changedTool) {
        String saved = read(SAVED.get(owner));
        if (changedTool == null) {
            return saved;
        }
        try {
            JsonNode packTree = JSON.readTree(saved);
            for (JsonNode tool : packTree.path("tools")) {
                if (changedTool.equals(tool.path("name").asText())) {
                    ((ObjectNode) tool).put("description", tool.path("description").asText() + " Changed.");
                    return JSON.writeValueAsString(packTree);
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        throw new IllegalArgumentException("no tool " + changedTool);
    }

    private static String changed(String tool) {
        return declarations("broker", tool);
    }

    /** The broker's declarations with one tool given a new input (and, when {@code alsoWording}, new wording). */
    private static String withNewInput(String tool, boolean alsoWording) {
        return withNewInput(tool, alsoWording, true);
    }

    /** The broker's declarations with one tool given a new input, which every call must give or which may be left out. */
    private static String withNewInput(String tool, boolean alsoWording, boolean required) {
        try {
            JsonNode tree = JSON.readTree(read(SAVED.get("broker")));
            for (JsonNode t : tree.path("tools")) {
                if (tool.equals(t.path("name").asText())) {
                    ObjectNode schema = (ObjectNode) t.path("inputSchema");
                    schema.withObject("properties").putObject("note").put("type", "string");
                    if (required) {
                        schema.withArray("required").add("note");
                    }
                    if (alsoWording) {
                        ((ObjectNode) t).put("description", t.path("description").asText() + " Changed.");
                    }
                    return JSON.writeValueAsString(tree);
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        throw new IllegalArgumentException("no tool " + tool);
    }

    /** The broker's declarations with one tool's annotation set. */
    private static String withAnnotation(String tool, String name, Object value) {
        try {
            JsonNode tree = JSON.readTree(read(SAVED.get("broker")));
            for (JsonNode t : tree.path("tools")) {
                if (tool.equals(t.path("name").asText())) {
                    ObjectNode a = ((ObjectNode) t).withObject("annotations");
                    if (value instanceof Boolean b) {
                        a.put(name, b);
                    } else {
                        a.put(name, String.valueOf(value));
                    }
                    return JSON.writeValueAsString(tree);
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        throw new IllegalArgumentException("no tool " + tool);
    }

    /** An agent's card with one skill's input modes changed. */
    private static String withInputModes(String owner, String skillId) {
        try {
            JsonNode tree = JSON.readTree(read(SAVED.get(owner)));
            for (JsonNode skill : tree.path("skills")) {
                if (skillId.equals(skill.path("id").asText())) {
                    ((ObjectNode) skill).putArray("inputModes").add("application/json");
                    return JSON.writeValueAsString(tree);
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        throw new IllegalArgumentException("no skill " + skillId);
    }

    /** Keeps every finance owner's declarations for the tenant, with any owner's text replaced. */
    private void keepFinance(String tenant, Map<String, String> replaced) {
        for (String owner : SAVED.keySet()) {
            keep(tenant, owner, replaced.getOrDefault(owner, declarations(owner, null)));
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
        CapabilitySyncEvent event = new CapabilitySyncEvent(tenant, a2a ? "A2A" : "MCP", owner, null,
                CapabilitySyncEvent.Trigger.CONNECT, ++sequence, Instant.now(), outcomes, items, List.of(), List.of(),
                "e-" + owner, "https://" + owner + ".example", a2a ? null : "2025-06-18", null, null);
        DefaultTransactionDefinition requiresNew = new DefaultTransactionDefinition(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        new TransactionTemplate(transactions, requiresNew).executeWithoutResult(s ->
                snapshotStore.apply(event, Instant.now()));
    }

    private IntentCapabilitySnapshotEntity kept(String tenant, String owner, String key) {
        String s256 = com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins.s256(key);
        return snapshots.findByWsTenantNameAndKindInAndStatus(tenant, List.of("TOOL", "SKILL"), "ACTIVE").stream()
                .filter(r -> r.getOwnerName().equals(owner) && r.getUpstreamKeyS256().equals(s256))
                .findFirst().orElseThrow();
    }

    private String keptPin(String tenant, String owner, String key) {
        return kept(tenant, owner, key).getPin();
    }

    private static String keptPinOf(String owner, String saved, String key) {
        return OfflinePins.pinsOf(owner, saved).items().stream().filter(d -> d.upstreamKey().equals(key))
                .findFirst().orElseThrow().pin();
    }

    private StoredLabel label(String tenant, String owner, String key) {
        return store.all(tenant).stream().filter(l -> l.owner().equals(owner) && l.key().equals(key))
                .findFirst().orElseThrow();
    }

    private IntentLabelEntity row(String tenant, String owner, String key) {
        return store.rows(tenant).stream().filter(r -> r.getOwnerName().equals(owner)
                && r.getUpstreamKey().equals(key)).findFirst().orElseThrow();
    }

    private Map<UUID, Integer> historyCounts(String tenant) {
        Map<UUID, Integer> out = new LinkedHashMap<>();
        for (StoredLabel l : store.all(tenant)) {
            out.put(l.id(), store.history(tenant, l.id()).size());
        }
        return out;
    }

    /** The finance pack, changed by {@code edit}, read through the same strict reader as the shipped file. */
    private static LabelPack pack(Consumer<ObjectNode> edit) {
        try {
            ObjectNode packTree = (ObjectNode) JSON.readTree(read(LabelPack.FINANCE));
            edit.accept(packTree);
            return LabelPack.parse(new ByteArrayInputStream(JSON.writeValueAsBytes(packTree)), "test pack");
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static ObjectNode label(ObjectNode packTree, String name) {
        for (JsonNode l : packTree.path("labels")) {
            if (name.equals(l.path("name").asText())) {
                return (ObjectNode) l;
            }
        }
        throw new IllegalArgumentException("no label " + name);
    }

    private static void remove(ObjectNode packTree, String name) {
        ArrayNode labels = (ArrayNode) packTree.path("labels");
        for (int i = 0; i < labels.size(); i++) {
            if (name.equals(labels.get(i).path("name").asText())) {
                labels.remove(i);
                return;
            }
        }
        throw new IllegalArgumentException("no label " + name);
    }

    private static LabelPack.PackLabel packLabel(LabelPack pack, String name) {
        return pack.labels().stream().filter(p -> p.label().name().equals(name)).findFirst().orElseThrow();
    }

    private DevSeed.Result seedWith(LabelPack pack, String tenant) {
        return new DevSeed(store, snapshots, pack, true).seed(tenant);
    }
}
