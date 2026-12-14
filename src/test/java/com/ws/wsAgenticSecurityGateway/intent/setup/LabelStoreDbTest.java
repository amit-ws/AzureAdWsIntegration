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

        assertThat(devSeed.seed(tenant)).isEqualTo(new DevSeed.Result(16, 16, 0, 0, 0));

        List<StoredLabel> all = store.all(tenant);
        assertThat(all).hasSize(16);
        assertThat(all.stream().filter(l -> l.label().type() == CapabilityType.TOOL)).hasSize(12);
        assertThat(all).allSatisfy(l -> {
            assertThat(l.status()).isEqualTo(LabelStatus.APPROVED);
            assertThat(l.version()).isEqualTo(1);
            assertThat(l.source()).isEqualTo("pack:finance/1");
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
        assertThat(deciding.byKey(CapabilityType.TOOL, "alphavantage", "GLOBAL_QUOTE")).isPresent();
        assertThat(deciding.byKey(CapabilityType.SKILL, "news", "sentiment")).isPresent();
        assertThat(deciding.byName(CapabilityType.TOOL, "broker_place_order")).isPresent();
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

        assertThat(devSeed.seed(tenant)).isEqualTo(new DevSeed.Result(16, 15, 0, 0, 1));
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
        assertThat(store.deciding(tenant).byKey(CapabilityType.TOOL, "broker", "place_order")).isPresent();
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

        assertThat(devSeed.seed(tenant)).isEqualTo(new DevSeed.Result(15, 15, 0, 0, 0));
        StoredLabel after = label(tenant, "alphavantage", "GLOBAL_QUOTE");
        assertThat(after.id()).isEqualTo(mine.id());
        assertThat(after.status()).isEqualTo(LabelStatus.DRAFT);
        assertThat(after.source()).isEqualTo("pack:house/1");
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
