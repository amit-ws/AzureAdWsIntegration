package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStore;
import com.ws.wsAgenticSecurityGateway.intent.setup.TenantLabelsFixture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Build order step 45, the config pack store on a real PostgreSQL started from an empty database: the key it relies on
 * exists and refuses a second row for one item; installing, approving and removing are written with their history in
 * order; two admins approving one item at once can't both win; two installs at once write the pack once; the upkeep
 * records items stopping and starting to decide again; and each tenant reads only its own items. The labels the items
 * rely on are given by the test, so each case says exactly which labels decide.
 */
@ThrowawayDatabaseTest
class PackStoreDbTest {

    private static final String DOOR = "agent-console";
    private static final String WHY = "Reviewed with the business owner.";

    @Autowired
    private IntentPackItemRepository items;
    @Autowired
    private IntentPackEventRepository events;
    @Autowired
    private PackFiles files;
    @Autowired
    private PackStore bean;
    @Autowired
    private PlatformTransactionManager transactions;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private PackToolFacts toolFacts;

    private final String tenant = "packs-" + UUID.randomUUID().toString().substring(0, 8);
    private final AtomicReference<LabelStore.TenantLabels> labelsNow = new AtomicReference<>();
    private PackStore store;

    @BeforeEach
    void setUp() {
        LabelStore labels = mock(LabelStore.class);
        when(labels.deciding(anyString())).thenAnswer(inv -> labelsNow.get());
        deciding();
        store = new PackStore(items, events, files, labels, mock(GatewayAuditService.class), transactions,
                new IntentProperties(), toolFacts);
    }

    @AfterEach
    void clean() {
        jdbc.update("delete from ws_agentic_security.intent_pack_event where ws_tenant_name like ?", tenant + "%");
        jdbc.update("delete from ws_agentic_security.intent_pack_item where ws_tenant_name like ?", tenant + "%");
    }

    private void deciding() {
        labelsNow.set(TenantLabelsFixture.of(List.of(PackStoreTest.placeOrder(LabelStatus.APPROVED, null, "symbol"),
                PackStoreTest.sendReport(LabelStatus.APPROVED)), List.of()));
    }

    private IntentPackItemEntity row(String tenantName, String section, String key) {
        return items.findByDoor(tenantName, DOOR).stream()
                .filter(r -> r.getSection().equals(section) && r.getItemKey().equals(key)).findFirst().orElseThrow();
    }

    private List<String> kinds(UUID item) {
        return store.history(tenant, item, 20).stream().map(IntentPackEventEntity::getKind).toList();
    }

    private Map<UUID, Long> seen() {
        Map<UUID, Long> m = new HashMap<>();
        items.findByDoor(tenant, DOOR).forEach(r -> m.put(r.getId(), r.getVersion()));
        return m;
    }

    @Test
    @DisplayName("The key exists, the gateway checked it at start, and it refuses a second row for one item")
    void key() {
        assertThat(items.countPackKeys()).isEqualTo(1L);
        assertThat(bean.shipped()).extracting(PackFile::name).containsExactly("finance", "support");
        assertThat(store.install(tenant, DOOR, "finance", WHY, "sub-1", "gw-admin", "req-1"))
                .isInstanceOf(PackStore.Done.class);
        IntentPackItemEntity order = row(tenant, "FORM", "order");
        IntentPackItemEntity copy = IntentPackItemEntity.builder().id(UUID.randomUUID()).wsTenantName(tenant)
                .doorClientId(DOOR).packName("finance").packVersion(1).section("FORM").itemKey("order")
                .title(order.getTitle()).body(order.getBody()).bodyS256(order.getBodyS256()).needs(order.getNeeds())
                .status(IntentPackItemEntity.DRAFT).version(1L).source(order.getSource())
                .changedAt(java.time.LocalDateTime.now(java.time.ZoneOffset.UTC)).changedBy("sub-2").reason(WHY).build();
        assertThatThrownBy(() -> items.saveAndFlush(copy)).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    @DisplayName("Install, approve, remove and install again: each written with its history, newest first")
    void lifecycle() {
        PackStore.Result installed = store.install(tenant, DOOR, "finance", WHY, "sub-1", "gw-admin", "req-1");
        assertThat(((PackStore.Done) installed).changed()).hasSize(137);
        assertThat(items.findByDoor(tenant, DOOR)).hasSize(137).allSatisfy(r -> {
            assertThat(r.getStatus()).isEqualTo(IntentPackItemEntity.DRAFT);
            assertThat(r.getVersion()).isEqualTo(1L);
            assertThat(r.getChangedBy()).isEqualTo("sub-1");
        });
        assertThat(withoutDigest(store.forms(tenant, DOOR))).as("the door has the pack, nothing in force yet")
                .isEqualTo(new PackStore.DoorForms(Set.of(), "finance"));
        String nothingInForce = store.forms(tenant, DOOR).digest();
        assertThat(nothingInForce).as("build order step 65: the door's forms have a fingerprint")
                .matches("[A-Za-z0-9_-]{43}");

        UUID order = row(tenant, "FORM", "order").getId();
        assertThat(store.approve(tenant, DOOR, order, 1L, WHY, "sub-1", "gw-admin", "req-2"))
                .as("its approval item goes first").isEqualTo(new PackStore.Refused(PackStoreTest.ORDER_WAITS));
        UUID asks = row(tenant, "APPROVAL", "order").getId();
        assertThat(store.approve(tenant, DOOR, asks, 1L, WHY, "sub-1", "gw-admin", "req-2"))
                .isInstanceOf(PackStore.Done.class);
        assertThat(store.approve(tenant, DOOR, order, 1L, WHY, "sub-1", "gw-admin", "req-2"))
                .as("then the kinds of value it reads").isEqualTo(new PackStore.Refused(PackStoreTest.COMPANY_WAITS));
        for (String kind : List.of("company", "shares")) {
            assertThat(store.approve(tenant, DOOR, row(tenant, "KIND", kind).getId(), 1L, WHY, "sub-1", "gw-admin",
                    "req-2")).as(kind).isInstanceOf(PackStore.Done.class);
        }
        assertThat(store.approve(tenant, DOOR, order, 1L, WHY, "sub-1", "gw-admin", "req-2"))
                .isInstanceOf(PackStore.Done.class);
        IntentPackItemEntity approved = items.findById(order).orElseThrow();
        assertThat(approved.getStatus()).isEqualTo(IntentPackItemEntity.APPROVED);
        assertThat(approved.getVersion()).isEqualTo(2L);
        assertThat(approved.getApprovedByName()).isEqualTo("gw-admin");
        assertThat(approved.getBound()).contains(PackStoreTest.ORDER_PIN);
        // Build order step 64: each part names the action of its one form in force.
        assertThat(withoutDigest(store.forms(tenant, DOOR))).isEqualTo(new PackStore.DoorForms(Set.of("change"),
                "finance", java.util.Map.of("change", "order")));
        assertThat(store.forms(tenant, DOOR).digest()).as("a form coming into force changes the fingerprint")
                .matches("[A-Za-z0-9_-]{43}").isNotEqualTo(nothingInForce)
                .isEqualTo(store.forms(tenant, DOOR).digest());

        assertThat(store.remove(tenant, DOOR, WHY, "sub-1", "gw-admin", "req-3")).isInstanceOf(PackStore.Done.class);
        assertThat(items.findByDoor(tenant, DOOR)).allSatisfy(r ->
                assertThat(r.getStatus()).isEqualTo(IntentPackItemEntity.RETIRED));
        assertThat(store.forms(tenant, DOOR)).isEqualTo(PackStore.DoorForms.NONE);

        assertThat(store.install(tenant, DOOR, "finance", WHY, "sub-1", "gw-admin", "req-4"))
                .isInstanceOf(PackStore.Done.class);
        IntentPackItemEntity again = items.findById(order).orElseThrow();
        assertThat(again.getStatus()).isEqualTo(IntentPackItemEntity.DRAFT);
        assertThat(again.getVersion()).isEqualTo(4L);
        assertThat(kinds(order)).containsExactly("INSTALLED", "REMOVED", "APPROVED", "INSTALLED");
        assertThat(items.findByDoor(tenant, DOOR)).hasSize(137);
    }

    @Test
    @DisplayName("Two admins approving one item at once: one approves it, the other is told it changed")
    void approvalsAtOnce() throws Exception {
        store.install(tenant, DOOR, "finance", WHY, "sub-1", "gw-admin", null);
        assertThat(store.approve(tenant, DOOR, row(tenant, "KIND", "company").getId(), 1L, WHY, "sub-1", "gw-admin",
                null)).as("its kind of value first").isInstanceOf(PackStore.Done.class);
        UUID research = row(tenant, "FORM", "research").getId();
        List<PackStore.Result> results = atOnce(
                () -> store.approve(tenant, DOOR, research, 1L, WHY, "sub-1", "Admin A", null),
                () -> store.approve(tenant, DOOR, research, 1L, WHY, "sub-2", "Admin B", null));
        assertThat(results).filteredOn(r -> r instanceof PackStore.Done).hasSize(1);
        assertThat(results).filteredOn(r -> r instanceof PackStore.Conflict).singleElement()
                .isEqualTo(new PackStore.Conflict(2L));
        assertThat(items.findById(research).orElseThrow().getVersion()).isEqualTo(2L);
        assertThat(kinds(research)).containsExactly("APPROVED", "INSTALLED");
    }

    @Test
    @DisplayName("Two installs at once write the pack once; approving several at once leaves no item half done")
    void installsAtOnce() throws Exception {
        List<PackStore.Result> results = atOnce(
                () -> store.install(tenant, DOOR, "finance", WHY, "sub-1", "Admin A", null),
                () -> store.install(tenant, DOOR, "finance", WHY, "sub-2", "Admin B", null));
        assertThat(results).filteredOn(r -> r instanceof PackStore.Done).hasSize(1);
        assertThat(results).filteredOn(r -> r instanceof PackStore.Unchanged).hasSize(1);
        assertThat(items.findByDoor(tenant, DOOR)).hasSize(137);
        assertThat(jdbc.queryForObject("select count(*) from ws_agentic_security.intent_pack_event "
                + "where ws_tenant_name = ? and kind = 'INSTALLED'", Long.class, tenant)).isEqualTo(137L);

        Map<UUID, Long> seen = seen();
        List<PackStore.Result> approvals = atOnce(
                () -> store.approveAll(tenant, DOOR, seen, WHY, "sub-1", "Admin A", null),
                () -> store.approveAll(tenant, DOOR, seen, WHY, "sub-2", "Admin B", null));
        assertThat(approvals).filteredOn(r -> r instanceof PackStore.Done d && d.changed().size() == 137).hasSize(1);
        assertThat(items.findByDoor(tenant, DOOR)).allSatisfy(r -> {
            assertThat(r.getStatus()).isEqualTo(IntentPackItemEntity.APPROVED);
            assertThat(r.getVersion()).isEqualTo(2L);
        });
        assertThat(jdbc.queryForObject("select count(*) from ws_agentic_security.intent_pack_event "
                + "where ws_tenant_name = ? and kind = 'APPROVED'", Long.class, tenant)).isEqualTo(137L);
    }

    @Test
    @DisplayName("The upkeep records items stopping when a tool changes, and deciding again when its label does")
    void upkeep() {
        store.install(tenant, DOOR, "finance", WHY, "sub-1", "gw-admin", null);
        store.approveAll(tenant, DOOR, seen(), WHY, "sub-1", "gw-admin", null);
        assertThat(store.upkeep(tenant)).containsExactly(0, 0);

        labelsNow.set(TenantLabelsFixture.of(List.of(PackStoreTest.sendReport(LabelStatus.APPROVED)),
                List.of(PackStoreTest.placeOrder(LabelStatus.STALE, "CHANGED", "symbol"))));
        assertThat(store.upkeep(tenant)).containsExactly(3, 0);
        IntentPackItemEntity order = row(tenant, "FORM", "order");
        assertThat(order.getSuspendedCause()).isEqualTo(PackStore.LABEL_CHANGED);
        assertThat(order.getSuspendedSince()).isNotNull();
        assertThat(order.getStatus()).as("still approved: it decides again on its own").isEqualTo("APPROVED");
        assertThat(withoutDigest(store.forms(tenant, DOOR))).isEqualTo(new PackStore.DoorForms(Set.of("read", "send"),
                "finance", java.util.Map.of("read", "look-up", "send", "send")));
        String suspended = store.forms(tenant, DOOR).digest();
        assertThat(store.upkeep(tenant)).as("nothing new").containsExactly(0, 0);

        deciding();
        assertThat(store.upkeep(tenant)).containsExactly(0, 3);
        assertThat(row(tenant, "FORM", "order").getSuspendedCause()).isNull();
        assertThat(kinds(order.getId())).containsExactly("RESUMED", "SUSPENDED", "APPROVED", "INSTALLED");
        assertThat(withoutDigest(store.forms(tenant, DOOR))).isEqualTo(new PackStore.DoorForms(
                Set.of("read", "change", "send"), "finance",
                java.util.Map.of("read", "look-up", "change", "order", "send", "send")));
        assertThat(store.forms(tenant, DOOR).digest()).as("a form set aside and back changes the fingerprint")
                .matches("[A-Za-z0-9_-]{43}").isNotEqualTo(suspended);
    }

    @Test
    @DisplayName("An order decides only while its approval item is: a lower gateway limit stops both, and both return")
    void approvalItemCarriesTheOrder() {
        store.install(tenant, DOOR, "finance", WHY, "sub-1", "gw-admin", null);
        store.approveAll(tenant, DOOR, seen(), WHY, "sub-1", "gw-admin", null);
        assertThat(store.forms(tenant, DOOR).parts()).containsExactlyInAnyOrder("read", "change", "send");

        // The gateway's own wait for a person's answer is lowered below the 10 minutes the pack's approvals wait.
        IntentProperties lower = new IntentProperties();
        lower.setApprovalTtl(java.time.Duration.ofMinutes(5));
        LabelStore labels = mock(LabelStore.class);
        when(labels.deciding(anyString())).thenAnswer(inv -> labelsNow.get());
        PackStore stricter = new PackStore(items, events, files, labels, mock(GatewayAuditService.class),
                new org.springframework.transaction.support.TransactionTemplate(transactions),
                java.time.Clock.systemUTC(), true, PackValidator.Ceilings.of(lower), toolFacts::of);
        assertThat(stricter.upkeep(tenant)).as("the order's and the send's six, and the plan that sends")
                .containsExactly(7, 0);
        IntentPackItemEntity asks = row(tenant, "APPROVAL", "order");
        IntentPackItemEntity order = row(tenant, "FORM", "order");
        assertThat(asks.getSuspendedCause()).isEqualTo(PackStore.FAILS_CHECKS);
        assertThat(asks.getSuspendedDetail()).isEqualTo("It fails the gateway's checks: \"Orders ask the person\" "
                + "waits 10 minutes for the person, longer than the gateway's own 5 minutes. A pack may only shorten "
                + "the wait.");
        assertThat(order.getSuspendedCause()).isEqualTo(PackStore.APPROVAL_NOT_IN_FORCE);
        assertThat(row(tenant, "ACTION", "order").getSuspendedCause()).isEqualTo(PackStore.APPROVAL_NOT_IN_FORCE);
        assertThat(stricter.forms(tenant, DOOR).parts()).as("nothing that moves money is read")
                .containsExactlyInAnyOrder("read");
        assertThat(jdbc.queryForObject("select count(*) from ws_agentic_security.intent_pack_event where "
                + "ws_tenant_name = ? and kind = 'SUSPENDED' and cause = ?", Long.class, tenant,
                PackStore.APPROVAL_NOT_IN_FORCE)).isEqualTo(4L);

        // The gateway's own limits again: everything decides again by itself, each return in its history.
        assertThat(store.upkeep(tenant)).containsExactly(0, 7);
        assertThat(store.forms(tenant, DOOR).parts()).containsExactlyInAnyOrder("read", "change", "send");
        assertThat(store.history(tenant, order.getId(), 1)).singleElement().satisfies(e -> {
            assertThat(e.getKind()).isEqualTo("RESUMED");
            assertThat(e.getReason()).isEqualTo("The approval item it decides with is in force again.");
        });
        assertThat(store.history(tenant, asks.getId(), 1)).singleElement()
                .satisfies(e -> assertThat(e.getReason()).isEqualTo("It passes the gateway's checks again."));
    }

    @Test
    @DisplayName("Each tenant reads only its own items")
    void tenantsApart() {
        String other = tenant + "-b";
        store.install(tenant, DOOR, "finance", WHY, "sub-1", "gw-admin", null);
        store.approveAll(tenant, DOOR, seen(), WHY, "sub-1", "gw-admin", null);
        assertThat(store.door(other, DOOR).items()).isEmpty();
        assertThat(store.forms(other, DOOR)).isEqualTo(PackStore.DoorForms.NONE);
        assertThat(store.item(other, row(tenant, "FORM", "order").getId())).isEmpty();
        assertThat(store.history(other, row(tenant, "FORM", "order").getId(), 20)).isEmpty();
        assertThat(store.approve(other, DOOR, row(tenant, "FORM", "order").getId(), 2L, WHY, "sub-1", "gw-admin",
                null)).isInstanceOf(PackStore.NotFound.class);
        store.install(other, DOOR, "finance", WHY, "sub-1", "gw-admin", null);
        assertThat(items.findByTenant(other)).hasSize(137).allSatisfy(r ->
                assertThat(r.getStatus()).isEqualTo(IntentPackItemEntity.DRAFT));
        assertThat(items.findByTenant(tenant)).allSatisfy(r ->
                assertThat(r.getStatus()).isEqualTo(IntentPackItemEntity.APPROVED));
    }

    @SafeVarargs
    private static <T> List<T> atOnce(Callable<T>... calls) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(calls.length);
        try {
            CountDownLatch go = new CountDownLatch(1);
            List<Future<T>> futures = new ArrayList<>();
            for (Callable<T> c : calls) {
                futures.add(pool.submit(() -> {
                    go.await();
                    return c.call();
                }));
            }
            go.countDown();
            List<T> out = new ArrayList<>();
            for (Future<T> f : futures) {
                out.add(f.get(60, TimeUnit.SECONDS));
            }
            return out;
        } finally {
            pool.shutdownNow();
        }
    }

    /** The door's forms without their fingerprint (build order step 65), which the tests check on their own. */
    private static PackStore.DoorForms withoutDigest(PackStore.DoorForms f) {
        return new PackStore.DoorForms(f.parts(), f.pack(), f.actions());
    }
}
