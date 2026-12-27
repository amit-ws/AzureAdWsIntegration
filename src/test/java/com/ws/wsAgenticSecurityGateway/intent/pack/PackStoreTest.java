package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStore;
import com.ws.wsAgenticSecurityGateway.intent.setup.TenantLabelsFixture;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Pageable;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionOperations;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Build order step 45: a door's config pack in the store. Installing drafts every item; an admin approves items, each
 * bound to the labels it relies on as they decide then; an item stops deciding when one of those labels stops deciding
 * as it did (its tool changed beyond wording, it isn't approved, or it was approved again with other content) and
 * decides again when it does; a tool whose wording alone changed keeps its items in force, flagged. A door reads only
 * through its own request forms in force. A made-up support-desk pack runs the same way.
 */
class PackStoreTest {

    static final String TENANT = "acme";
    static final String CONSOLE = "agent-console";
    static final String DESK = "desk-app";
    static final String REASON = "Reviewed with the business owner.";
    static final String ORDER_PIN = "RSZ4JzdyIQEgZuPyz9T3sPW0yEsMIJFqWk9mY8uAtUg";
    static final String SEND_PIN = "ilN42pc1kZz2Az7TvFPhaMtVJW0TMlS9hMMmqJGkltU";
    /** A request form approved before its kind of value (build order step 61). */
    static final String COMPANY_WAITS = "Approve \"A company\" first. A request form reads a part of a request only "
            + "while its kind of value is in force.";
    static final String ORDER_WAITS = "Approve \"Orders ask the person\" first. \"Place an order\" moves money and its "
            + "request names no amount, so it asks the person every time.";

    final Map<UUID, IntentPackItemEntity> rows = new LinkedHashMap<>();
    final List<IntentPackEventEntity> events = new ArrayList<>();
    final AtomicReference<LabelStore.TenantLabels> labelsNow = new AtomicReference<>();
    final MovingClock clock = new MovingClock(Instant.parse("2026-12-20T05:00:00Z"));
    IntentPackItemRepository items;
    IntentPackEventRepository history;
    LabelStore labels;
    GatewayAuditService audit;
    PackStore store;
    PackFiles files;

    @BeforeEach
    void setUp() {
        items = mock(IntentPackItemRepository.class);
        history = mock(IntentPackEventRepository.class);
        labels = mock(LabelStore.class);
        audit = mock(GatewayAuditService.class);
        when(items.holdTenantChanges(anyString())).thenReturn(1L);
        when(items.countPackKeys()).thenReturn(1L);
        when(items.save(any())).thenAnswer(inv -> {
            IntentPackItemEntity e = inv.getArgument(0);
            rows.put(e.getId(), e);
            return e;
        });
        when(items.findById(any())).thenAnswer(inv -> Optional.ofNullable(rows.get((UUID) inv.getArgument(0))));
        when(items.findByTenant(anyString())).thenAnswer(inv -> rows.values().stream()
                .filter(r -> r.getWsTenantName().equals(inv.getArgument(0)))
                .sorted(Comparator.comparing(IntentPackItemEntity::getDoorClientId)
                        .thenComparing(IntentPackItemEntity::getSection).thenComparing(IntentPackItemEntity::getItemKey))
                .toList());
        when(items.findByDoor(anyString(), anyString())).thenAnswer(inv -> rows.values().stream()
                .filter(r -> r.getWsTenantName().equals(inv.getArgument(0))
                        && r.getDoorClientId().equals(inv.getArgument(1)))
                .sorted(Comparator.comparing(IntentPackItemEntity::getSection)
                        .thenComparing(IntentPackItemEntity::getItemKey))
                .toList());
        when(items.tenantsWithApproved()).thenAnswer(inv -> rows.values().stream()
                .filter(r -> IntentPackItemEntity.APPROVED.equals(r.getStatus()))
                .map(IntentPackItemEntity::getWsTenantName).distinct().toList());
        when(history.save(any())).thenAnswer(inv -> {
            events.add(inv.getArgument(0));
            return inv.getArgument(0);
        });
        when(history.history(anyString(), any(), any(Pageable.class))).thenAnswer(inv -> events.stream()
                .filter(e -> e.getWsTenantName().equals(inv.getArgument(0)) && e.getItemId().equals(inv.getArgument(1)))
                .sorted(Comparator.comparing(IntentPackEventEntity::getAt).reversed()
                        .thenComparing(Comparator.comparing(IntentPackEventEntity::getItemVersion).reversed()))
                .limit(((Pageable) inv.getArgument(2)).getPageSize())
                .toList());
        when(labels.deciding(anyString())).thenAnswer(inv -> labelsNow.get());
        labelsNow.set(TenantLabelsFixture.of(List.of(), List.of()));
        files = new PackFiles(List.of(PackFile.read(PackFileTest.finance()), PackFile.read(PackFileTest.supportDesk()),
                PackFile.read(PackFileTest.travelDesk())));
        store = new PackStore(items, history, files, labels, audit, direct(), clock, true);
    }

    // ── Installing ──────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("Installing drafts every item; nothing is read at the door until items are approved")
    void installDraftsEverything() {
        PackStore.Result r = install(CONSOLE, "finance");
        assertThat(r).isInstanceOf(PackStore.Done.class);
        assertThat(((PackStore.Done) r).changed()).hasSize(137);
        assertThat(rows.values()).allSatisfy(row -> {
            assertThat(row.getStatus()).isEqualTo(IntentPackItemEntity.DRAFT);
            assertThat(row.getVersion()).isEqualTo(1L);
            assertThat(row.getSource()).isEqualTo("pack:finance/15");
            assertThat(row.getBound()).isNull();
            assertThat(row.getReason()).isEqualTo(REASON);
            assertThat(row.getChangedBy()).isEqualTo("sub-admin");
        });
        assertThat(events).hasSize(137).allSatisfy(e -> assertThat(e.getKind()).isEqualTo("INSTALLED"));
        verify(audit, times(1)).auditIntentPackChanged(eq(TENANT), eq(CONSOLE), eq("finance"), eq(15), eq("INSTALLED"),
                argThat(l -> l.size() == 137), eq(Map.of()), eq("sub-admin"), eq("Admin A"), eq(REASON), eq("req-1"));

        PackStore.DoorForms forms = store.forms(TENANT, CONSOLE);
        assertThat(forms.any()).isFalse();
        assertThat(forms.pack()).isEqualTo("finance");
        assertThat(store.door(TENANT, CONSOLE).count(PackStore.State.DRAFT)).isEqualTo(137);
    }

    @Test
    @DisplayName("Installing again changes nothing; another pack or version is refused; a bad request is refused")
    void installRefusals() {
        install(CONSOLE, "finance");
        assertThat(install(CONSOLE, "finance")).isInstanceOf(PackStore.Unchanged.class);
        assertThat(events).hasSize(137);
        verify(audit, times(1)).auditIntentPackChanged(any(), any(), any(), anyInt(), any(), any(), any(), any(),
                any(), any(), any());

        assertThat(install(CONSOLE, "support-desk")).isEqualTo(new PackStore.Refused(
                "This door has the finance config pack. Remove it before installing another one."));
        PackFiles v9 = new PackFiles(List.of(PackFile.read(PackFileTest.edit(PackFileTest.finance(),
                root -> root.put("packVersion", 16)))));
        PackStore newer = new PackStore(items, history, v9, labels, audit, direct(), clock, true);
        assertThat(newer.install(TENANT, CONSOLE, "finance", REASON, "sub-admin", "Admin A", "req-2"))
                .isEqualTo(new PackStore.Refused("This door has version 15 of the finance config pack. A pack can't be "
                        + "updated in place yet: remove it, then install version 16."));
        assertThat(install(CONSOLE, "playbook")).isEqualTo(new PackStore.Invalid(PackStore.NO_PACK));
        assertThat(store.install(TENANT, CONSOLE, "finance", "short", "sub-admin", "Admin A", "r"))
                .isEqualTo(new PackStore.Invalid(PackStore.BAD_REASON));
        assertThat(store.install(TENANT, CONSOLE, "finance", null, "sub-admin", "Admin A", "r"))
                .isEqualTo(new PackStore.Invalid(PackStore.BAD_REASON));
    }

    // ── Approving and what a door reads ─────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("An item needing a label is approved only once the label decides, and is bound to it")
    void approvalBindsToTheLabel() {
        install(CONSOLE, "finance");
        // A form reads a part of a request only while its kind of value is in force (build order step 61).
        assertThat(approve(row(CONSOLE, "FORM", "research"))).isEqualTo(new PackStore.Refused(COMPANY_WAITS));
        approveKinds(CONSOLE);
        assertThat(approve(row(CONSOLE, "FORM", "research"))).isInstanceOf(PackStore.Done.class);
        assertThat(store.forms(TENANT, CONSOLE).parts()).containsExactly("read");
        // Build order step 64: the part names its one form's action.
        assertThat(store.forms(TENANT, CONSOLE).actions()).isEqualTo(Map.of("read", "look-up"));

        IntentPackItemEntity order = row(CONSOLE, "FORM", "order");
        assertThat(approve(order)).isEqualTo(new PackStore.Refused("Approve the label of broker_place_order on the "
                + "Intent setup page first: its label isn't approved."));
        assertThat(order.getStatus()).isEqualTo(IntentPackItemEntity.DRAFT);

        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol")), List.of()));
        // An order moves money and names no amount: its form decides only with its approval in force.
        assertThat(approve(order)).isEqualTo(new PackStore.Refused(ORDER_WAITS));
        assertThat(approve(row(CONSOLE, "APPROVAL", "order"))).isInstanceOf(PackStore.Done.class);
        assertThat(approve(order)).isInstanceOf(PackStore.Done.class);
        assertThat(order.getStatus()).isEqualTo(IntentPackItemEntity.APPROVED);
        assertThat(order.getVersion()).isEqualTo(2L);
        assertThat(order.getApprovedBy()).isEqualTo("sub-admin");
        List<PackStore.Bound> bound = PackStore.boundOf(order);
        assertThat(bound).singleElement().satisfies(b -> {
            assertThat(b.name()).isEqualTo("broker_place_order");
            assertThat(b.pin()).isEqualTo(ORDER_PIN);
            assertThat(b.meaning()).isEqualTo(PackStore.meaning(placeOrder(LabelStatus.APPROVED, null, "symbol")));
        });
        assertThat(store.forms(TENANT, CONSOLE).parts()).containsExactlyInAnyOrder("read", "change");
        assertThat(events.get(events.size() - 1).getKind()).isEqualTo("APPROVED");
        assertThat(events.get(events.size() - 1).getBound()).isEqualTo(order.getBound());

        assertThat(approve(order)).as("in force already").isInstanceOf(PackStore.Unchanged.class);
        assertThat(store.approve(TENANT, CONSOLE, order.getId(), 1, REASON, "sub-admin", "Admin A", "r"))
                .isEqualTo(new PackStore.Conflict(2));
        assertThat(store.approve(TENANT, DESK, order.getId(), 2, REASON, "sub-admin", "Admin A", "r"))
                .as("another door's item").isInstanceOf(PackStore.NotFound.class);
        assertThat(store.approve("other", CONSOLE, order.getId(), 2, REASON, "sub-admin", "Admin A", "r"))
                .as("another tenant's item").isInstanceOf(PackStore.NotFound.class);
        assertThat(store.approve(TENANT, CONSOLE, order.getId(), 2, "short", "sub-admin", "Admin A", "r"))
                .isEqualTo(new PackStore.Invalid(PackStore.BAD_REASON));
    }

    @Test
    @DisplayName("A label whose tool changed beyond wording suspends the items on it; wording alone keeps them, flagged")
    void staleLabelSuspends() {
        approveFinance();
        assertThat(store.forms(TENANT, CONSOLE).parts()).containsExactlyInAnyOrder("read", "change", "send");

        // Only the tool's wording changed: the label still decides, so the items stay in force, flagged.
        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.STALE, StoredLabel.WORDING, "symbol"),
                sendReport(LabelStatus.APPROVED)), List.of()));
        store.forget(TENANT);
        PackStore.ItemView order = view(CONSOLE, "FORM", "order");
        assertThat(order.state()).isEqualTo(PackStore.State.IN_FORCE);
        assertThat(order.flagged()).isEqualTo("The tool broker_place_order changed its wording only; its label still "
                + "decides.");
        assertThat(order.needs()).singleElement().satisfies(n -> {
            assertThat(n.decides()).isTrue();
            assertThat(n.wordingChanged()).isTrue();
        });
        assertThat(store.forms(TENANT, CONSOLE).parts()).containsExactlyInAnyOrder("read", "change", "send");

        // The tool changed beyond its wording: the order items stop; research and sends go on.
        labelsNow.set(TenantLabelsFixture.of(List.of(sendReport(LabelStatus.APPROVED)),
                List.of(placeOrder(LabelStatus.STALE, StoredLabel.CHANGED, "symbol"))));
        store.forget(TENANT);
        order = view(CONSOLE, "FORM", "order");
        assertThat(order.state()).isEqualTo(PackStore.State.SUSPENDED);
        assertThat(order.cause()).isEqualTo(PackStore.LABEL_CHANGED);
        assertThat(order.causeText()).isEqualTo("The tool broker_place_order changed since its label was approved; its "
                + "label waits for review.");
        assertThat(order.canApprove()).isFalse();
        assertThat(view(CONSOLE, "APPROVAL", "order").state()).isEqualTo(PackStore.State.SUSPENDED);
        assertThat(view(CONSOLE, "ACTION", "order").state()).isEqualTo(PackStore.State.SUSPENDED);
        assertThat(view(CONSOLE, "FORM", "research").state()).isEqualTo(PackStore.State.IN_FORCE);
        assertThat(view(CONSOLE, "FORM", "send").state()).isEqualTo(PackStore.State.IN_FORCE);
        assertThat(store.forms(TENANT, CONSOLE).parts()).containsExactlyInAnyOrder("read", "send");
        assertThat(approve(row(CONSOLE, "FORM", "order"))).isEqualTo(new PackStore.Refused("Approve the label of "
                + "broker_place_order on the Intent setup page first: its tool changed since its label was "
                + "approved."));
    }

    @Test
    @DisplayName("A label approved again with other content suspends its items until an admin approves them again")
    void relabelledToolNeedsTheItemApprovedAgain() {
        approveFinance();
        // Its note and tool version may change without touching what the label says.
        StoredLabel renoted = withNoteAndPin(placeOrder(LabelStatus.APPROVED, null, "symbol"), "Another note.",
                "AnotherPinOfTheSameToolxxxxxxxxxxxxxxxxxxxx");
        labelsNow.set(TenantLabelsFixture.of(List.of(renoted, sendReport(LabelStatus.APPROVED)), List.of()));
        store.forget(TENANT);
        assertThat(view(CONSOLE, "FORM", "order").state()).isEqualTo(PackStore.State.IN_FORCE);

        // What it says changed (the value is read from another input): the item must be approved again.
        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "ticker"),
                sendReport(LabelStatus.APPROVED)), List.of()));
        store.forget(TENANT);
        PackStore.ItemView order = view(CONSOLE, "FORM", "order");
        assertThat(order.state()).isEqualTo(PackStore.State.SUSPENDED);
        assertThat(order.cause()).isEqualTo(PackStore.LABEL_DIFFERENT);
        assertThat(order.canApprove()).as("its approval item goes first").isFalse();
        assertThat(order.waitsFor()).isEqualTo("Orders ask the person");
        assertThat(view(CONSOLE, "APPROVAL", "order").canApprove()).isTrue();
        assertThat(store.forms(TENANT, CONSOLE).has("change")).isFalse();

        assertThat(approve(row(CONSOLE, "FORM", "order"))).isEqualTo(new PackStore.Refused(ORDER_WAITS));
        assertThat(approve(row(CONSOLE, "APPROVAL", "order"))).isInstanceOf(PackStore.Done.class);
        assertThat(view(CONSOLE, "FORM", "order").canApprove()).isTrue();
        assertThat(approve(row(CONSOLE, "FORM", "order"))).isInstanceOf(PackStore.Done.class);
        assertThat(view(CONSOLE, "FORM", "order").state()).isEqualTo(PackStore.State.IN_FORCE);
        assertThat(store.forms(TENANT, CONSOLE).has("change")).isTrue();

        // The label taken away altogether.
        labelsNow.set(TenantLabelsFixture.of(List.of(sendReport(LabelStatus.APPROVED)), List.of()));
        store.forget(TENANT);
        assertThat(view(CONSOLE, "FORM", "order").cause()).isEqualTo(PackStore.LABEL_NOT_APPROVED);
        assertThat(view(CONSOLE, "FORM", "order").causeText()).isEqualTo("The label of broker_place_order isn't "
                + "approved.");
    }

    @Test
    @DisplayName("The upkeep records each stop and each return once, in the item's history and the audit trail")
    void upkeepRecordsChanges() {
        approveFinance();
        int before = events.size();
        assertThat(store.upkeep(TENANT)).containsExactly(0, 0);
        assertThat(events).hasSize(before);

        labelsNow.set(TenantLabelsFixture.of(List.of(sendReport(LabelStatus.APPROVED)),
                List.of(placeOrder(LabelStatus.STALE, StoredLabel.CHANGED, "symbol"))));
        clock.move(60);
        assertThat(store.upkeep(TENANT)).containsExactly(3, 0);
        List<IntentPackEventEntity> stops = events.subList(before, events.size());
        assertThat(stops).hasSize(3).allSatisfy(e -> {
            assertThat(e.getKind()).isEqualTo("SUSPENDED");
            assertThat(e.getCause()).isEqualTo(PackStore.LABEL_CHANGED);
            assertThat(e.getActorKind()).isEqualTo(IntentPackEventEntity.SYSTEM);
            assertThat(e.getReason()).contains("broker_place_order");
        });
        IntentPackItemEntity order = row(CONSOLE, "FORM", "order");
        assertThat(order.getSuspendedCause()).isEqualTo(PackStore.LABEL_CHANGED);
        assertThat(order.getSuspendedSince()).isEqualTo(clock.now());
        verify(audit, times(1)).auditIntentPackItemsState(eq(TENANT), eq(CONSOLE), eq(true),
                argThat(l -> l.size() == 3 && l.stream().allMatch(s -> s.why().contains("changed since its label"))));

        assertThat(store.upkeep(TENANT)).as("no new change").containsExactly(0, 0);
        assertThat(events).hasSize(before + 3);

        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol"),
                sendReport(LabelStatus.APPROVED)), List.of()));
        clock.move(60);
        assertThat(store.upkeep(TENANT)).containsExactly(0, 3);
        assertThat(events.subList(before + 3, events.size())).hasSize(3)
                .allSatisfy(e -> assertThat(e.getKind()).isEqualTo("RESUMED"));
        assertThat(order.getSuspendedCause()).isNull();
        verify(audit, times(1)).auditIntentPackItemsState(eq(TENANT), eq(CONSOLE), eq(false),
                argThat(l -> l.size() == 3));
        assertThat(store.history(TENANT, order.getId(), 10)).extracting(IntentPackEventEntity::getKind)
                .containsExactly("RESUMED", "SUSPENDED", "APPROVED", "INSTALLED");
    }

    @Test
    @DisplayName("The upkeep notes a change of reason without counting a second stop")
    void upkeepNotesAnotherReason() {
        approveFinance();
        labelsNow.set(TenantLabelsFixture.of(List.of(sendReport(LabelStatus.APPROVED)),
                List.of(placeOrder(LabelStatus.STALE, StoredLabel.CHANGED, "symbol"))));
        store.upkeep(TENANT);
        int before = events.size();
        labelsNow.set(TenantLabelsFixture.of(List.of(sendReport(LabelStatus.APPROVED)), List.of()));
        assertThat(store.upkeep(TENANT)).containsExactly(0, 0);
        assertThat(events.subList(before, events.size())).hasSize(3).allSatisfy(e -> {
            assertThat(e.getKind()).isEqualTo("SUSPENDED");
            assertThat(e.getCause()).isEqualTo(PackStore.LABEL_NOT_APPROVED);
        });
        verify(audit, times(1)).auditIntentPackItemsState(eq(TENANT), eq(CONSOLE), eq(true), any());
    }

    @Test
    @DisplayName("Approving several skips items changed since the page was read and items whose labels don't decide")
    void approveSeveral() {
        install(CONSOLE, "finance");
        Map<UUID, Long> seen = new LinkedHashMap<>();
        rows.values().forEach(r -> seen.put(r.getId(), r.getVersion()));
        IntentPackItemEntity research = row(CONSOLE, "FORM", "research");
        seen.put(research.getId(), 7L);
        labelsNow.set(TenantLabelsFixture.of(List.of(sendReport(LabelStatus.APPROVED)), List.of()));

        PackStore.Result r = store.approveAll(TENANT, CONSOLE, seen, REASON, "sub-admin", "Admin A", "req-3");
        assertThat(r).isInstanceOf(PackStore.Done.class);
        PackStore.Done done = (PackStore.Done) r;
        assertThat(done.skipped()).containsEntry("Research on companies", "it changed since the page was read")
                .containsEntry("An order", "Approve the label of broker_place_order on the Intent setup page first: "
                        + "its label isn't approved.")
                .containsEntry("Board summary", "Approve \"Research on companies\" first. A plan is offered only "
                        + "while the request forms its steps use are in force.")
                .hasSize(5);
        assertThat(done.changed()).hasSize(132);
        assertThat(store.forms(TENANT, CONSOLE).parts()).containsExactly("send");
        verify(audit).auditIntentPackChanged(eq(TENANT), eq(CONSOLE), eq("finance"), eq(15), eq("APPROVED"),
                argThat(l -> l.size() == 132), eq(done.skipped()), eq("sub-admin"), eq("Admin A"), eq(REASON),
                eq("req-3"));
        assertThat(store.approveAll(TENANT, CONSOLE, Map.of(), REASON, "s", "n", "r"))
                .isEqualTo(new PackStore.Refused(PackStore.NOTHING_TO_APPROVE));
    }

    @Test
    @DisplayName("Removing retires every item with its history kept; the door then reads nothing")
    void removeAndInstallAgain() {
        approveFinance();
        IntentPackItemEntity order = row(CONSOLE, "FORM", "order");
        assertThat(store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "req-4"))
                .isInstanceOf(PackStore.Done.class);
        assertThat(rows.values()).allSatisfy(r -> assertThat(r.getStatus()).isEqualTo(IntentPackItemEntity.RETIRED));
        assertThat(store.forms(TENANT, CONSOLE).any()).isFalse();
        assertThat(store.forms(TENANT, CONSOLE).pack()).isNull();
        assertThat(store.door(TENANT, CONSOLE).pack()).isNull();
        assertThat(store.door(TENANT, CONSOLE).items()).isEmpty();
        verify(audit).auditIntentPackChanged(eq(TENANT), eq(CONSOLE), eq("finance"), eq(15), eq("REMOVED"),
                argThat(l -> l.size() == 137), eq(Map.of()), eq("sub-admin"), eq("Admin A"), eq(REASON), eq("req-4"));
        assertThat(store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r"))
                .isEqualTo(new PackStore.Refused(PackStore.NOTHING_TO_REMOVE));
        assertThat(approve(order)).isEqualTo(new PackStore.Refused(PackStore.RETIRED_ITEM));

        // Installing again starts from drafts; the items keep their history and their versions go on.
        assertThat(install(CONSOLE, "finance")).isInstanceOf(PackStore.Done.class);
        assertThat(order.getStatus()).isEqualTo(IntentPackItemEntity.DRAFT);
        assertThat(order.getVersion()).isEqualTo(4L);
        assertThat(order.getBound()).isNull();
        assertThat(store.history(TENANT, order.getId(), 10)).extracting(IntentPackEventEntity::getKind)
                .containsExactly("INSTALLED", "REMOVED", "APPROVED", "INSTALLED");
        // And another pack can go on the door once it is removed.
        store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r");
        assertThat(install(CONSOLE, "support-desk")).isInstanceOf(PackStore.Done.class);
    }

    @Test
    @DisplayName("Each door reads through its own pack only")
    void doorsDontShare() {
        approveFinance();
        install(DESK, "support-desk");
        assertThat(store.forms(TENANT, DESK).any()).isFalse();
        assertThat(store.forms(TENANT, CONSOLE).parts()).containsExactlyInAnyOrder("read", "change", "send");
        assertThat(store.forms("other-tenant", CONSOLE).any()).isFalse();
        assertThat(store.forms(TENANT, "unknown-app").any()).isFalse();
        assertThat(store.forms(null, CONSOLE)).isEqualTo(PackStore.DoorForms.NONE);
        assertThat(store.forms(TENANT, null)).isEqualTo(PackStore.DoorForms.NONE);
    }

    @Test
    @DisplayName("A made-up support-desk pack runs the same way, its relation included")
    void syntheticPack() {
        install(DESK, "support-desk");
        StoredLabel refund = tool("helpdesk", "refund", "SyntheticRefundToolPin000000000000000000001", ToolEffect.WRITE);
        StoredLabel notify = tool("helpdesk", "notify", "SyntheticNotifyToolPin000000000000000000001", ToolEffect.SEND);
        StoredLabel find = tool("helpdesk", "find_tickets", "SyntheticFindToolPin00000000000000000000001",
                ToolEffect.READ);
        labelsNow.set(TenantLabelsFixture.of(List.of(refund, notify, find), List.of()));
        Map<UUID, Long> seen = new LinkedHashMap<>();
        rows.values().stream().filter(r -> r.getDoorClientId().equals(DESK)).forEach(r -> seen.put(r.getId(),
                r.getVersion()));
        PackStore.Done done = (PackStore.Done) store.approveAll(TENANT, DESK, seen, REASON, "sub-admin", "Admin A",
                "r");
        assertThat(done.changed()).hasSize(18);
        assertThat(done.skipped()).isEmpty();
        assertThat(store.forms(TENANT, DESK).parts()).containsExactlyInAnyOrder("read", "change", "send");
        assertThat(store.forms(TENANT, DESK).pack()).isEqualTo("support-desk");

        labelsNow.set(TenantLabelsFixture.of(List.of(refund, notify), List.of(withStatus(find, LabelStatus.STALE,
                StoredLabel.CHANGED))));
        store.forget(TENANT);
        PackStore.DoorPack desk = store.door(TENANT, DESK);
        assertThat(desk.count(PackStore.State.SUSPENDED)).isEqualTo(1);
        assertThat(desk.items()).filteredOn(i -> i.state() == PackStore.State.SUSPENDED).singleElement()
                .satisfies(i -> assertThat(i.section()).isEqualTo(PackSection.RELATION));
        assertThat(store.forms(TENANT, DESK).parts()).containsExactlyInAnyOrder("read", "change", "send");
    }

    @Test
    @DisplayName("The development setup installs once and approves what its labels allow; a removed pack stays removed")
    void developmentSetup() {
        labelsNow.set(TenantLabelsFixture.of(List.of(sendReport(LabelStatus.APPROVED)), List.of()));
        assertThat(store.devSeed(TENANT, CONSOLE, "finance")).containsExactly(137, 134);
        assertThat(store.forms(TENANT, CONSOLE).parts()).containsExactlyInAnyOrder("read", "send");
        assertThat(row(CONSOLE, "FORM", "send").getApprovedByName()).isEqualTo("Automatic development setup");
        assertThat(store.devSeed(TENANT, CONSOLE, "finance")).as("nothing more to do").containsExactly(0, 0);

        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol"),
                sendReport(LabelStatus.APPROVED)), List.of()));
        assertThat(store.devSeed(TENANT, CONSOLE, "finance")).as("its labels decide now").containsExactly(0, 3);
        assertThat(store.forms(TENANT, CONSOLE).parts()).containsExactlyInAnyOrder("read", "change", "send");

        store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r");
        assertThat(store.devSeed(TENANT, CONSOLE, "finance")).as("an admin removed it").containsExactly(0, 0);
        assertThat(store.forms(TENANT, CONSOLE).any()).isFalse();
        assertThat(store.devSeed(TENANT, CONSOLE, "nope")).containsExactly(0, 0);
    }

    @Test
    @DisplayName("The development setup never approves an item an admin installed")
    void developmentSetupLeavesAdminsItems() {
        install(CONSOLE, "finance");
        assertThat(store.devSeed(TENANT, CONSOLE, "finance")).containsExactly(0, 0);
        assertThat(store.forms(TENANT, CONSOLE).any()).isFalse();
    }

    @Test
    @DisplayName("Reading a door's forms never fails: a read error gives the forms read before, or none")
    void readsNeverFail() {
        approveFinance();
        assertThat(store.forms(TENANT, CONSOLE).any()).isTrue();
        when(items.findByTenant(anyString())).thenThrow(new IllegalStateException("database down"));
        assertThat(store.forms(TENANT, CONSOLE).parts()).as("the copy read before")
                .containsExactlyInAnyOrder("read", "change", "send");
        store.forget(TENANT);
        assertThat(store.forms(TENANT, CONSOLE)).as("nothing read before").isEqualTo(PackStore.DoorForms.NONE);
        when(labels.deciding(anyString())).thenThrow(new IllegalStateException("labels down"));
        assertThat(store.forms(TENANT, CONSOLE)).isEqualTo(PackStore.DoorForms.NONE);
    }

    @Test
    @DisplayName("A change the database refuses is reported as unavailable, and nothing is audited")
    void writeFailure() {
        when(items.holdTenantChanges(anyString())).thenThrow(new IllegalStateException("lock timeout"));
        assertThat(install(CONSOLE, "finance")).isInstanceOf(PackStore.Unavailable.class);
        verify(audit, never()).auditIntentPackChanged(any(), any(), any(), anyInt(), any(), any(), any(), any(),
                any(), any(), any());
        verify(audit, never()).auditIntentPackItemsState(any(), any(), anyBoolean(), any());
    }

    @Test
    @DisplayName("A label's fingerprint covers what it says, its risk and its tool, never its note or tool version")
    void meaning() {
        StoredLabel a = placeOrder(LabelStatus.APPROVED, null, "symbol");
        assertThat(PackStore.meaning(a)).isEqualTo(PackStore.meaning(withNoteAndPin(a, "x", "y".repeat(43))));
        assertThat(PackStore.meaning(a)).hasSize(43);
        assertThat(PackStore.meaning(a)).isNotEqualTo(PackStore.meaning(placeOrder(LabelStatus.APPROVED, null,
                "ticker")));
        StoredLabel riskier = new StoredLabel(a.id(), a.tenant(), a.protocol(), a.owner(), a.key(), a.version(),
                a.status(), LabelRiskTier.MEDIUM, a.label(), a.pinFormat(), a.pin(), a.source(), a.approvedBy(),
                a.approvedAt(), a.reason(), a.endpointS256(), a.endpointOrigin());
        assertThat(PackStore.meaning(a)).isNotEqualTo(PackStore.meaning(riskier));
        StoredLabel elsewhere = new StoredLabel(a.id(), a.tenant(), a.protocol(), "broker2", a.key(), a.version(),
                a.status(), a.riskTier(), a.label(), a.pinFormat(), a.pin(), a.source(), a.approvedBy(),
                a.approvedAt(), a.reason(), a.endpointS256(), a.endpointOrigin());
        assertThat(PackStore.meaning(a)).isNotEqualTo(PackStore.meaning(elsewhere));
    }

    @Test
    @DisplayName("The pack table's key is checked when the gateway starts")
    void keyCheckedAtStart() {
        store.afterSingletonsInstantiated();
        when(items.countPackKeys()).thenReturn(0L);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> store.afterSingletonsInstantiated())
                .hasMessageContaining("uk_intent_pack_item_door_key");
    }

    // ── The gateway's checks (step 46) ──────────────────────────────────────────────────────────────────

    static final String OVER_LIMIT = "\"Tickets one request may name\" is 50 tickets, above the gateway's own limit of "
            + "10. A pack may only lower the gateway's limits.";
    static final String NOTE_MUST_ASK = "\"Send a note\" moves money and its request names no amount, so it must ask "
            + "the person every time: the pack needs an approval for it that asks every time.";
    static final String OTHER_SEND_PIN = "AnotherVersionOfSendReportxxxxxxxxxxxxxxxxx";

    @Test
    @DisplayName("A shipped pack the checks refuse can't be installed: the refusal lists what to fix, nothing is written")
    void brokenPackCantBeInstalled() {
        PackFiles broken = new PackFiles(PackFiles.load("classpath*:intent/testpacks-broken/broken-over-limit/pack.json"));
        PackStore s = new PackStore(items, history, broken, labels, audit, direct(), clock, true);
        assertThat(PackStore.refusals(s.shippedChecks(broken.find("broken-over-limit").orElseThrow())))
                .containsExactly(OVER_LIMIT);
        assertThat(s.install(TENANT, DESK, "broken-over-limit", REASON, "sub-admin", "Admin A", "r"))
                .isEqualTo(new PackStore.Refused(PackStore.CANT_INSTALL, List.of(OVER_LIMIT)));
        assertThat(rows).isEmpty();
        assertThat(events).isEmpty();
        verify(audit, never()).auditIntentPackChanged(any(), any(), any(), anyInt(), any(), any(), any(), any(),
                any(), any(), any());
        s.afterSingletonsInstantiated(); // warns about the pack; the gateway still starts
        assertThat(PackStore.refusals(store.shippedChecks(files.find("finance").orElseThrow()))).isEmpty();
    }

    @Test
    @DisplayName("An item the checks refuse in the tenant can't be approved; approved, it stops until it passes again")
    void itemsFailingChecks() {
        AtomicReference<Boolean> noteMovesMoney = new AtomicReference<>(true);
        store = withFacts((tenant, n) -> "notify".equals(n.key())
                ? new PackToolFacts.Declared(noteMovesMoney.get(), false) : PackToolFacts.Declared.NO_MONEY);
        install(DESK, "support-desk");
        labelsNow.set(TenantLabelsFixture.of(List.of(
                tool("helpdesk", "refund", "SyntheticRefundToolPin000000000000000000001", ToolEffect.WRITE),
                tool("helpdesk", "notify", "SyntheticNotifyToolPin000000000000000000001", ToolEffect.SEND),
                tool("helpdesk", "find_tickets", "SyntheticFindToolPin00000000000000000000001", ToolEffect.READ)),
                List.of()));

        // The note's tool declares that it moves money, and the pack has no approval that asks for it.
        PackStore.ItemView note = view(DESK, "FORM", "note-sent");
        assertThat(note.canApprove()).isFalse();
        assertThat(note.refusal()).isNotNull();
        assertThat(note.checks()).filteredOn(PackValidator.Finding::refuses).singleElement()
                .satisfies(f -> assertThat(f.text()).isEqualTo(NOTE_MUST_ASK));
        assertThat(approve(row(DESK, "FORM", "note-sent"))).isEqualTo(new PackStore.Refused(NOTE_MUST_ASK));
        PackStore.Done done = (PackStore.Done) store.approveAll(TENANT, DESK, seen(DESK), REASON, "sub-admin",
                "Admin A", "r");
        assertThat(done.skipped()).isEqualTo(Map.of("A note sent", NOTE_MUST_ASK, "Send a note", NOTE_MUST_ASK,
                "Close out a complaint", "Approve \"A note sent\" first. A plan is offered only while the request "
                        + "forms its steps use are in force."));
        assertThat(done.changed()).hasSize(15);
        assertThat(store.forms(TENANT, DESK).parts()).containsExactlyInAnyOrder("read", "change");

        // It declares no money after all: everything is approved.
        noteMovesMoney.set(false);
        assertThat(((PackStore.Done) store.approveAll(TENANT, DESK, seen(DESK), REASON, "sub-admin", "Admin A",
                "r")).changed()).as("both, and the plan that sends one").hasSize(3);
        assertThat(store.forms(TENANT, DESK).parts()).containsExactlyInAnyOrder("read", "change", "send");

        // It declares money again: the upkeep stops both items and the plan that sends one, records why once, and they
        // return when it passes.
        noteMovesMoney.set(true);
        clock.move(60);
        int before = events.size();
        assertThat(store.upkeep(TENANT)).containsExactly(3, 0);
        assertThat(events.subList(before, events.size())).filteredOn(e -> !e.getCause()
                .equals(PackStore.FORM_NOT_IN_FORCE)).hasSize(2).allSatisfy(e -> {
            assertThat(e.getKind()).isEqualTo("SUSPENDED");
            assertThat(e.getCause()).isEqualTo(PackStore.FAILS_CHECKS);
            assertThat(e.getReason()).isEqualTo("It fails the gateway's checks: " + NOTE_MUST_ASK);
        });
        assertThat(view(DESK, "FORM", "note-sent").state()).isEqualTo(PackStore.State.SUSPENDED);
        assertThat(view(DESK, "FORM", "note-sent").causeText()).isEqualTo("It fails the gateway's checks: " + NOTE_MUST_ASK);
        assertThat(store.forms(TENANT, DESK).parts()).containsExactlyInAnyOrder("read", "change");
        assertThat(store.upkeep(TENANT)).as("no new change").containsExactly(0, 0);

        noteMovesMoney.set(false);
        clock.move(60);
        assertThat(store.upkeep(TENANT)).containsExactly(0, 3);
        assertThat(store.history(TENANT, row(DESK, "FORM", "note-sent").getId(), 1)).singleElement()
                .satisfies(e -> assertThat(e.getReason()).isEqualTo("It passes the gateway's checks again."));
        assertThat(store.forms(TENANT, DESK).parts()).containsExactlyInAnyOrder("read", "change", "send");
    }

    @Test
    @DisplayName("An order's form and action wait for its approval item; approving all approves that item first")
    void ordersWaitForTheirApproval() {
        install(CONSOLE, "finance");
        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol"),
                sendReport(LabelStatus.APPROVED)), List.of()));
        PackStore.ItemView form = view(CONSOLE, "FORM", "order");
        assertThat(form.canApprove()).isFalse();
        assertThat(form.waitsFor()).isEqualTo("Orders ask the person");
        assertThat(form.checks()).singleElement().satisfies(f -> {
            assertThat(f.refuses()).isFalse();
            assertThat(f.headline()).isEqualTo("No amount: always asks");
        });
        assertThat(view(CONSOLE, "ACTION", "order").waitsFor()).isEqualTo("Orders ask the person");
        // Every form waits for the kinds of value it reads too (build order step 61): research for "A company".
        PackStore.ItemView research = view(CONSOLE, "FORM", "research");
        assertThat(research.waitsFor()).isEqualTo("A company");
        assertThat(research.waitsForSection()).isEqualTo(PackSection.KIND);
        assertThat(research.waitsForKey()).isEqualTo("company");
        assertThat(research.dependsOn()).containsExactly("KIND/company");
        assertThat(form.dependsOn()).containsExactly("APPROVAL/order", "KIND/company", "KIND/shares");
        assertThat(research.checks()).isEmpty();

        PackStore.Done done = (PackStore.Done) store.approveAll(TENANT, CONSOLE, seen(CONSOLE), REASON, "sub-admin",
                "Admin A", "r");
        assertThat(done.skipped()).isEmpty();
        assertThat(done.changed()).hasSize(137);
        assertThat(view(CONSOLE, "FORM", "order").state()).isEqualTo(PackStore.State.IN_FORCE);
        assertThat(view(CONSOLE, "FORM", "order").waitsFor()).isNull();
        assertThat(view(CONSOLE, "FORM", "order").checks()).as("still flagged: it always asks").hasSize(1);
    }

    @Test
    @DisplayName("step 61: approving a form with its kind of value approves the kind first, whatever order the page "
            + "sent them in; a form sent without its kind waits for it")
    void formsWithTheirKinds() {
        install(CONSOLE, "finance");
        IntentPackItemEntity research = row(CONSOLE, "FORM", "research");
        IntentPackItemEntity company = row(CONSOLE, "KIND", "company");
        PackStore.Done alone = (PackStore.Done) store.approveAll(TENANT, CONSOLE,
                Map.of(research.getId(), research.getVersion()), REASON, "sub-admin", "Admin A", "r1");
        assertThat(alone.changed()).isEmpty();
        assertThat(alone.skipped()).containsExactly(Map.entry("Research on companies", COMPANY_WAITS));
        assertThat(store.forms(TENANT, CONSOLE).parts()).isEmpty();

        Map<UUID, Long> seen = new LinkedHashMap<>();
        seen.put(research.getId(), research.getVersion());
        seen.put(company.getId(), company.getVersion());
        PackStore.Done both = (PackStore.Done) store.approveAll(TENANT, CONSOLE, seen, REASON, "sub-admin",
                "Admin A", "r2");
        assertThat(both.skipped()).isEmpty();
        assertThat(both.changed()).hasSize(2);
        assertThat(view(CONSOLE, "KIND", "company").state()).isEqualTo(PackStore.State.IN_FORCE);
        assertThat(view(CONSOLE, "FORM", "research").state()).isEqualTo(PackStore.State.IN_FORCE);
        assertThat(store.forms(TENANT, CONSOLE).parts()).containsExactly("read");
    }

    @Test
    @DisplayName("A tool whose label decides for another version is flagged, and what both versions declare counts")
    void otherVersion() {
        store = withFacts((tenant, n) -> OTHER_SEND_PIN.equals(n.pin()) ? new PackToolFacts.Declared(true, false)
                : PackToolFacts.Declared.NO_MONEY);
        approveFinance();
        assertThat(view(CONSOLE, "ACTION", "send").checks()).isEmpty();

        // The report tool's label is approved again for another version; what the label says is the same.
        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol"),
                withNoteAndPin(sendReport(LabelStatus.APPROVED), "Another note.", OTHER_SEND_PIN)), List.of()));
        PackStore.ItemView send = view(CONSOLE, "ACTION", "send");
        assertThat(send.state()).isEqualTo(PackStore.State.IN_FORCE);
        assertThat(send.checks()).extracting(PackValidator.Finding::text).containsExactlyInAnyOrder(
                "\"Send a report\" was written for another version of broker_send_report than the one its label "
                        + "decides for now. The gateway checks it against what both versions declare.",
                "\"Send a report\" moves money and its request names no amount, so it asks the person every time.");
        assertThat(view(CONSOLE, "APPROVAL", "send").checks()).singleElement()
                .satisfies(f -> assertThat(f.headline()).isEqualTo("Written for another tool version"));
        assertThat(view(CONSOLE, "FORM", "send").state()).as("its approval item is in force")
                .isEqualTo(PackStore.State.IN_FORCE);
        assertThat(view(CONSOLE, "FORM", "order").checks()).singleElement()
                .satisfies(f -> assertThat(f.headline()).isEqualTo("No amount: always asks"));
    }

    @Test
    @DisplayName("A tool whose definition can't be read may move money; its pack's own version alone doesn't count")
    void unknownFacts() {
        store = withFacts((tenant, n) -> OTHER_SEND_PIN.equals(n.pin()) ? PackToolFacts.Declared.NO_MONEY
                : PackToolFacts.Declared.UNKNOWN);
        install(CONSOLE, "finance");
        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol"),
                sendReport(LabelStatus.APPROVED)), List.of()));
        assertThat(view(CONSOLE, "ACTION", "send").checks()).extracting(PackValidator.Finding::text).containsExactly(
                "\"Send a report\" may move money (what its tool declares couldn't be read) and its request names no "
                        + "amount, so it asks the person every time.");
        assertThat(view(CONSOLE, "FORM", "send").waitsFor()).isEqualTo("Reports sent ask the person");

        // Its label decides for another version, whose definition is known: what the gateway lets through is known.
        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol"),
                withNoteAndPin(sendReport(LabelStatus.APPROVED), "Another note.", OTHER_SEND_PIN)), List.of()));
        assertThat(view(CONSOLE, "ACTION", "send").checks()).extracting(PackValidator.Finding::headline)
                .containsExactly("Written for another tool version");
        assertThat(view(CONSOLE, "FORM", "send").waitsFor()).as("its approval isn't needed now; its kind still is")
                .isEqualTo("An email address");
    }

    @Test
    @DisplayName("When the checks themselves fail, every item is refused: nothing is approved unchecked")
    void checksThatFailCloseTheDoor() {
        store = withFacts((tenant, n) -> {
            throw new IllegalStateException("definitions down");
        });
        install(CONSOLE, "finance");
        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol"),
                sendReport(LabelStatus.APPROVED)), List.of()));
        assertThat(store.door(TENANT, CONSOLE).items()).hasSize(137).allSatisfy(i -> {
            assertThat(i.canApprove()).isFalse();
            assertThat(i.refusal()).isNotNull().satisfies(f -> assertThat(f.headline()).isEqualTo("Couldn't be checked"));
        });
        assertThat(approve(row(CONSOLE, "FORM", "research"))).isInstanceOf(PackStore.Refused.class);
        assertThat(store.forms(TENANT, CONSOLE).any()).isFalse();
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────

    // ── Editing a text's wording (build order step 54) ───────────────────────────────────────────────────────

    @org.junit.jupiter.api.Nested
    @DisplayName("Editing a text's wording")
    class WordingEdits {

        static final String WHY = "Our analysts call it company research.";

        PackStore.Result edit(IntentPackItemEntity r, String text, String textOne) {
            return store.editWording(TENANT, CONSOLE, r.getId(), r.getVersion(), text, textOne, WHY, "sub-admin",
                    "Admin A", "req-e");
        }

        String inForce(WordingKey key, Map<String, ?> fills) {
            return store.wording(TENANT, CONSOLE).text(key, fills);
        }

        @Test
        @DisplayName("A draft's text changes at once and decides nothing until approved; the history keeps the text")
        void draftEditedInPlace() {
            install(CONSOLE, "finance");
            IntentPackItemEntity r = row(CONSOLE, "WORDING", "line-read");
            long before = r.getVersion();
            PackStore.Result done = edit(r, "  Company research on {named} ", null);
            assertThat(done).isInstanceOf(PackStore.Done.class);
            assertThat(r.getBody()).isEqualTo("{\"text\":\"Company research on {named}\"}");
            assertThat(r.getVersion()).isEqualTo(before + 1);
            assertThat(r.hasProposal()).isFalse();
            assertThat(r.getStatus()).isEqualTo(IntentPackItemEntity.DRAFT);
            assertThat(inForce(WordingKey.LINE_READ, Map.of("named", "ABC"))).as("a draft decides nothing")
                    .isEqualTo("Information on ABC");
            assertThat(events).last().satisfies(e -> {
                assertThat(e.getKind()).isEqualTo(IntentPackEventEntity.EDITED);
                assertThat(e.getBody()).isEqualTo("{\"text\":\"Company research on {named}\"}");
                assertThat(e.getReason()).isEqualTo(WHY);
            });
            verify(audit).auditIntentPackChanged(eq(TENANT), eq(CONSOLE), eq("finance"), eq(15), eq("EDITED"),
                    eq(List.of(r.getTitle())), eq(Map.of()), eq("sub-admin"), eq("Admin A"), eq(WHY), eq("req-e"));
            assertThat(approve(r)).isInstanceOf(PackStore.Done.class);
            assertThat(inForce(WordingKey.LINE_READ, Map.of("named", "ABC"))).isEqualTo("Company research on ABC");
        }

        @Test
        @DisplayName("An approved text keeps showing while its edit waits; approving the edit puts it in force")
        void approvedTextWaitsForApproval() {
            approveFinance();
            IntentPackItemEntity r = row(CONSOLE, "WORDING", "line-read");
            String approved = r.getBody();
            assertThat(edit(r, "Company research on {named}", null)).isInstanceOf(PackStore.Done.class);
            assertThat(r.getBody()).as("the text in force is untouched").isEqualTo(approved);
            assertThat(r.getStatus()).isEqualTo(IntentPackItemEntity.APPROVED);
            assertThat(r.hasProposal()).isTrue();
            assertThat(r.getProposedBody()).isEqualTo("{\"text\":\"Company research on {named}\"}");
            assertThat(r.getProposedBy()).isEqualTo("sub-admin");
            assertThat(r.getProposedByName()).isEqualTo("Admin A");
            assertThat(r.getProposedReason()).isEqualTo(WHY);
            assertThat(events).last().as("the history keeps the edit's words").satisfies(e -> {
                assertThat(e.getKind()).isEqualTo(IntentPackEventEntity.EDITED);
                assertThat(e.getBody()).isEqualTo("{\"text\":\"Company research on {named}\"}");
                assertThat(e.getReason()).isEqualTo(WHY);
            });
            assertThat(inForce(WordingKey.LINE_READ, Map.of("named", "ABC"))).as("people still read the approved text")
                    .isEqualTo("Research on ABC");

            assertThat(edit(r, "Company research on {named}", null)).as("the same edit again")
                    .isEqualTo(new PackStore.Unchanged());
            PackStore.Result ok = store.approve(TENANT, CONSOLE, r.getId(), r.getVersion(), REASON, "sub-admin",
                    "Admin A", "req-a");
            assertThat(ok).as("the admin who edited it may approve it, with a reason").isInstanceOf(PackStore.Done.class);
            assertThat(r.hasProposal()).isFalse();
            assertThat(r.getBody()).isEqualTo("{\"text\":\"Company research on {named}\"}");
            assertThat(inForce(WordingKey.LINE_READ, Map.of("named", "ABC"))).isEqualTo("Company research on ABC");
            assertThat(events).last().satisfies(e -> {
                assertThat(e.getKind()).isEqualTo(IntentPackEventEntity.APPROVED);
                assertThat(e.getBody()).isEqualTo("{\"text\":\"Company research on {named}\"}");
            });
            assertThat(store.approve(TENANT, CONSOLE, r.getId(), r.getVersion(), REASON, "sub-admin", "Admin A", "r"))
                    .as("nothing waits now").isEqualTo(new PackStore.Unchanged());
        }

        @Test
        @DisplayName("An edit back to the approved text drops the waiting edit; dropping one keeps the approved text")
        void dropping() {
            approveFinance();
            IntentPackItemEntity r = row(CONSOLE, "WORDING", "line-read");
            assertThat(edit(r, "Research on {named}", null)).as("the approved text, unedited")
                    .isEqualTo(new PackStore.Unchanged());
            edit(r, "Company research on {named}", null);
            assertThat(edit(r, "Research on {named}", null)).isInstanceOf(PackStore.Done.class);
            assertThat(r.hasProposal()).isFalse();
            assertThat(events).last().satisfies(e -> {
                assertThat(e.getKind()).isEqualTo(IntentPackEventEntity.EDIT_DROPPED);
                assertThat(e.getBody()).isEqualTo("{\"text\":\"Company research on {named}\"}");
            });

            edit(r, "Company research on {named}", null);
            assertThat(store.dropEdit(TENANT, CONSOLE, r.getId(), r.getVersion() - 1, WHY, "sub-admin", "Admin A",
                    "r")).isEqualTo(new PackStore.Conflict(r.getVersion()));
            assertThat(store.dropEdit(TENANT, CONSOLE, r.getId(), r.getVersion(), WHY, "sub-admin", "Admin A",
                    "req-d")).isInstanceOf(PackStore.Done.class);
            assertThat(r.hasProposal()).isFalse();
            assertThat(r.getProposedBy()).isNull();
            assertThat(inForce(WordingKey.LINE_READ, Map.of("named", "ABC"))).isEqualTo("Research on ABC");
            verify(audit).auditIntentPackChanged(eq(TENANT), eq(CONSOLE), eq("finance"), eq(15), eq("EDIT_DROPPED"),
                    eq(List.of(r.getTitle())), eq(Map.of()), eq("sub-admin"), eq("Admin A"), eq(WHY), eq("req-d"));
            assertThat(store.dropEdit(TENANT, CONSOLE, r.getId(), r.getVersion(), WHY, "sub-admin", "Admin A", "r"))
                    .isEqualTo(new PackStore.Refused(PackStore.NO_EDIT));
            assertThat(store.dropEdit(TENANT, CONSOLE, r.getId(), r.getVersion(), "short", "sub-admin", "Admin A",
                    "r")).isEqualTo(new PackStore.Invalid(PackStore.BAD_REASON));
        }

        @Test
        @DisplayName("Approving every item takes the waiting edits the page showed, and skips one changed since")
        void approveAllTakesWaitingEdits() {
            approveFinance();
            IntentPackItemEntity read = row(CONSOLE, "WORDING", "line-read");
            IntentPackItemEntity calls = row(CONSOLE, "WORDING", "calls");
            edit(read, "Company research on {named}", null);
            edit(calls, "checks", "check");
            Map<UUID, Long> seen = seen(CONSOLE);
            edit(calls, "lookups done", "lookup done");
            PackStore.Result r = store.approveAll(TENANT, CONSOLE, seen, REASON, "sub-admin", "Admin A", "req-all");
            assertThat(r).isInstanceOf(PackStore.Done.class);
            assertThat(((PackStore.Done) r).changed()).containsExactly(read);
            assertThat(((PackStore.Done) r).skipped()).containsEntry(calls.getTitle(),
                    "it changed since the page was read");
            assertThat(inForce(WordingKey.LINE_READ, Map.of("named", "ABC"))).isEqualTo("Company research on ABC");
            assertThat(store.wording(TENANT, CONSOLE).calls()).as("still the approved words").isEqualTo("lookups");
            assertThat(calls.hasProposal()).isTrue();
        }

        @Test
        @DisplayName("An edit that fails the checks is refused with what to fix; a value left out is only a warning")
        void checks() {
            install(CONSOLE, "finance");
            IntentPackItemEntity r = row(CONSOLE, "WORDING", "line-read");
            assertThat(edit(r, "Research on {ticker}", null)).isInstanceOfSatisfying(PackStore.Refused.class, f -> {
                assertThat(f.message()).isEqualTo(PackStore.EDIT_REFUSED);
                assertThat(f.details()).singleElement().asString().contains("{ticker}");
            });
            assertThat(edit(r, "", null)).isEqualTo(new PackStore.Refused(PackStore.EDIT_REFUSED,
                    List.of("Write the text: 1 to 300 characters on one line.")));
            assertThat(edit(r, "x".repeat(301), null)).isEqualTo(new PackStore.Refused(PackStore.EDIT_REFUSED,
                    List.of("The text must be 1 to 300 characters on one line.")));
            assertThat(edit(r, "Research\non {named}", null)).isEqualTo(new PackStore.Refused(
                    PackStore.EDIT_REFUSED, List.of("The text must be 1 to 300 characters on one line.")));
            assertThat(edit(r, "Research on {named}", "one")).isEqualTo(new PackStore.Refused(
                    PackStore.EDIT_REFUSED, List.of(PackStore.NO_ONE)));
            assertThat(edit(r, "Research for rule intent-confirm-order on {named}", null))
                    .isInstanceOf(PackStore.Refused.class);
            assertThat(edit(r, "Research on {named}", null)).as("nothing changed: the draft's own text")
                    .isEqualTo(new PackStore.Unchanged());
            assertThat(r.getVersion()).as("nothing was saved").isEqualTo(1);

            PackStore.WordingCheck c = store.checkWording(WordingKey.LINE_READ, r.getTitle(), "Our research", null);
            assertThat(c.ok()).isTrue();
            assertThat(c.warnings()).containsExactly("It leaves out {named}, so people won't see the values the "
                    + "request named.");
            PackStore.WordingCheck counts = store.checkWording(WordingKey.LINE_OTHERS, "t", "{named} and {limit} more",
                    "{named} and one more");
            assertThat(counts.ok()).isTrue();
            assertThat(counts.warnings()).as("a wording for one may leave out the number").isEmpty();
        }

        @Test
        @DisplayName("A waiting edit is checked again when approved: one the checks refuse now stays waiting, unapplied")
        void waitingEditCheckedAgain() {
            approveFinance();
            IntentPackItemEntity r = row(CONSOLE, "WORDING", "line-read");
            String approved = r.getBody();
            assertThat(edit(r, "Company research on {named}", null)).isInstanceOf(PackStore.Done.class);
            // The gateway's checks changed after the edit was saved: it now names a value the gateway doesn't fill.
            r.setProposedBody("{\"text\":\"Research on {ticker}\"}");
            PackStore.Result one = store.approve(TENANT, CONSOLE, r.getId(), r.getVersion(), REASON, "sub-admin",
                    "Admin A", "req-a");
            assertThat(one).isInstanceOfSatisfying(PackStore.Refused.class, f -> {
                assertThat(f.message()).isEqualTo(PackStore.EDIT_REFUSED);
                assertThat(f.details()).singleElement().asString().contains("{ticker}");
            });
            assertThat(r.getBody()).as("the approved text stays in force").isEqualTo(approved);
            assertThat(r.hasProposal()).as("the edit still waits, to be dropped or changed").isTrue();

            PackStore.Result all = store.approveAll(TENANT, CONSOLE, Map.of(r.getId(), r.getVersion()), REASON,
                    "sub-admin", "Admin A", "req-all");
            assertThat(all).isInstanceOfSatisfying(PackStore.Done.class, d -> {
                assertThat(d.changed()).doesNotContain(r);
                assertThat(d.skipped()).containsKey(r.getTitle());
                assertThat(d.skipped().get(r.getTitle())).contains("{ticker}");
            });
            assertThat(r.getBody()).isEqualTo(approved);
            assertThat(inForce(WordingKey.LINE_READ, Map.of("named", "ABC"))).isEqualTo("Research on ABC");
        }

        @Test
        @DisplayName("Only a text's wording can be edited, and only on its own door and tenant")
        void onlyWording() {
            install(CONSOLE, "finance");
            IntentPackItemEntity kind = row(CONSOLE, "KIND", "company");
            assertThat(edit(kind, "A firm", null)).isEqualTo(new PackStore.Refused(PackStore.NOT_WORDING));
            IntentPackItemEntity room = row(CONSOLE, "LIMIT", "open-room");
            String limit = room.getBody();
            assertThat(edit(room, "up to {limit} more", null)).as("a limit whose key a text also has stays a limit")
                    .isEqualTo(new PackStore.Refused(PackStore.NOT_WORDING));
            assertThat(room.getBody()).isEqualTo(limit);
            IntentPackItemEntity r = row(CONSOLE, "WORDING", "line-read");
            assertThat(store.editWording(TENANT, "other-door", r.getId(), r.getVersion(), "x {named}", null, WHY, "s",
                    "A", "r")).isEqualTo(new PackStore.NotFound());
            assertThat(store.editWording("other-tenant", CONSOLE, r.getId(), r.getVersion(), "x {named}", null, WHY,
                    "s", "A", "r")).isEqualTo(new PackStore.NotFound());
            assertThat(store.editWording(TENANT, CONSOLE, r.getId(), r.getVersion() + 3, "x {named}", null, WHY, "s",
                    "A", "r")).isEqualTo(new PackStore.Conflict(r.getVersion()));
            assertThat(store.editWording(TENANT, CONSOLE, r.getId(), r.getVersion(), "x {named}", null, "short", "s",
                    "A", "r")).isEqualTo(new PackStore.Invalid(PackStore.BAD_REASON));
            store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r");
            assertThat(store.editWording(TENANT, CONSOLE, r.getId(), r.getVersion(), "x {named}", null, WHY, "s",
                    "A", "r")).isEqualTo(new PackStore.Refused(PackStore.RETIRED_ITEM));
        }

        @Test
        @DisplayName("A preview shows the edit as people would read it, in the door's words, and checks it")
        void preview() {
            approveFinance();
            IntentPackItemEntity r = row(CONSOLE, "WORDING", "line-read");
            PackStore.Preview p = store.preview(TENANT, CONSOLE, "Agent console", r.getId(),
                    "Company research on {named}", null, 3).orElseThrow();
            assertThat(p.check().ok()).isTrue();
            assertThat(p.samples()).extracting(com.ws.wsAgenticSecurityGateway.intent.service.WordingSamples.Sample::text)
                    .containsExactly("Company research on ABC and XYZ");
            assertThat(inForce(WordingKey.LINE_READ, Map.of("named", "ABC"))).as("a preview saves nothing")
                    .isEqualTo("Research on ABC");

            IntentPackItemEntity others = row(CONSOLE, "WORDING", "line-others");
            assertThat(store.preview(TENANT, CONSOLE, "Agent console", others.getId(),
                    "{named}, plus up to {limit} more firms", "{named}, plus one more firm", 3).orElseThrow()
                    .samples()).extracting(com.ws.wsAgenticSecurityGateway.intent.service.WordingSamples.Sample::text)
                    .containsExactly("Open research on ABC, plus up to 3 more firms",
                            "Open research on ABC, plus one more firm");

            IntentPackItemEntity change = row(CONSOLE, "WORDING", "line-change");
            assertThat(store.preview(TENANT, CONSOLE, "Agent console", change.getId(), "Trade: {action}", null, 3)
                    .orElseThrow().samples()).extracting(
                            com.ws.wsAgenticSecurityGateway.intent.service.WordingSamples.Sample::text)
                    .containsExactly("Trade: buy 10 ABC");

            PackStore.Preview bad = store.preview(TENANT, CONSOLE, "Agent console", r.getId(), "On {tickers}", null,
                    3).orElseThrow();
            assertThat(bad.check().ok()).isFalse();
            assertThat(bad.samples()).isEmpty();
            assertThat(store.preview(TENANT, CONSOLE, "Agent console", row(CONSOLE, "KIND", "company").getId(),
                    "x", null, 3)).isEmpty();
            assertThat(store.preview(TENANT, "other-door", "x", r.getId(), "x", null, 3)).isEmpty();
        }

        @Test
        @DisplayName("The page can show the pack's own text beside an edited one")
        void shippedText() {
            approveFinance();
            IntentPackItemEntity r = row(CONSOLE, "WORDING", "line-read");
            assertThat(store.shippedBody(r)).isEqualTo("{\"text\":\"Research on {named}\"}");
            edit(r, "Company research on {named}", null);
            store.approve(TENANT, CONSOLE, r.getId(), r.getVersion(), REASON, "sub-admin", "Admin A", "r");
            assertThat(store.shippedBody(r)).as("still the pack's own").isEqualTo("{\"text\":\"Research on {named}\"}");
            assertThat(r.getBody()).isNotEqualTo(store.shippedBody(r));
        }
    }

    // ── Each door's limits, and editing one (build order step 62) ───────────────────────────────────────────

    @org.junit.jupiter.api.Nested
    @DisplayName("Each door's limits, and editing one")
    class LimitEdits {

        static final String WHY = "Fewer lookups while the desk is short staffed.";

        PackStore.Result edit(IntentPackItemEntity r, Integer value) {
            return store.editLimit(TENANT, CONSOLE, r.getId(), r.getVersion(), value, WHY, "sub-admin", "Admin A",
                    "req-l");
        }

        @Test
        @DisplayName("A door's limits are its approved limit items in force; drafts set none; read once per copy")
        void inForceOnly() {
            install(CONSOLE, "finance");
            assertThat(store.limits(TENANT, CONSOLE)).as("drafts decide nothing").isEmpty();
            approveFinance();
            Map<String, Integer> l = store.limits(TENANT, CONSOLE);
            assertThat(l).containsExactlyInAnyOrderEntriesOf(Map.of("named-most", 10, "open-room", 10,
                    "calls-per-value", 30, "calls-per-request", 100, "read-request-lifetime", 15,
                    "change-request-lifetime", 5, "read-seconds", 4, "read-tokens", 256));
            assertThat(store.limits(TENANT, CONSOLE)).as("the same copy").isSameAs(l);
            assertThat(store.limits(TENANT, "other-door")).isEmpty();
            assertThat(store.limits(TENANT, null)).isEmpty();
            assertThat(store.limits(null, CONSOLE)).isEmpty();
        }

        @Test
        @DisplayName("A limit whose number can't be read sets nothing: the gateway's own applies")
        void unreadable() {
            approveFinance();
            IntentPackItemEntity r = row(CONSOLE, "LIMIT", "open-room");
            r.setBody("{\"unit\":\"companies\",\"value\":\"three\"}");
            store.forget(TENANT);
            assertThat(store.limits(TENANT, CONSOLE)).doesNotContainKey("open-room").containsKey("named-most");
        }

        @Test
        @DisplayName("A draft limit's number changes at once and decides nothing until approved; the unit is kept")
        void draftEditedInPlace() {
            install(CONSOLE, "finance");
            IntentPackItemEntity r = row(CONSOLE, "LIMIT", "open-room");
            long before = r.getVersion();
            assertThat(edit(r, 1)).isInstanceOf(PackStore.Done.class);
            assertThat(r.getBody()).isEqualTo("{\"unit\":\"companies\",\"value\":1}");
            assertThat(r.getVersion()).isEqualTo(before + 1);
            assertThat(r.hasProposal()).isFalse();
            assertThat(store.limits(TENANT, CONSOLE)).isEmpty();
            assertThat(events).last().satisfies(e -> {
                assertThat(e.getKind()).isEqualTo(IntentPackEventEntity.EDITED);
                assertThat(e.getReason()).isEqualTo(WHY);
            });
            verify(audit).auditIntentPackChanged(eq(TENANT), eq(CONSOLE), eq("finance"), eq(15), eq("EDITED"),
                    eq(List.of(r.getTitle())), eq(Map.of()), eq("sub-admin"), eq("Admin A"), eq(WHY), eq("req-l"));
            assertThat(edit(r, 1)).as("the same number again").isInstanceOf(PackStore.Unchanged.class);
            assertThat(approve(r)).isInstanceOf(PackStore.Done.class);
            assertThat(store.limits(TENANT, CONSOLE)).containsEntry("open-room", 1);
        }

        @Test
        @DisplayName("An approved limit keeps deciding while its edit waits; approving the edit puts it in force; "
                + "editing back drops it")
        void approvedLimitWaits() {
            approveFinance();
            IntentPackItemEntity r = row(CONSOLE, "LIMIT", "open-room");
            String approved = r.getBody();
            assertThat(edit(r, 2)).isInstanceOf(PackStore.Done.class);
            assertThat(r.getBody()).isEqualTo(approved);
            assertThat(r.hasProposal()).isTrue();
            assertThat(r.getProposedBody()).isEqualTo("{\"unit\":\"companies\",\"value\":2}");
            assertThat(store.limits(TENANT, CONSOLE)).as("still the approved number").containsEntry("open-room", 10);
            assertThat(edit(r, 2)).as("the same waiting edit").isInstanceOf(PackStore.Unchanged.class);
            assertThat(edit(r, 10)).as("back to the approved number drops the waiting edit")
                    .isInstanceOf(PackStore.Done.class);
            assertThat(r.hasProposal()).isFalse();
            assertThat(events).last().extracting(IntentPackEventEntity::getKind)
                    .isEqualTo(IntentPackEventEntity.EDIT_DROPPED);
            assertThat(edit(r, 10)).isInstanceOf(PackStore.Unchanged.class);
            assertThat(edit(r, 1)).isInstanceOf(PackStore.Done.class);
            assertThat(approve(r)).isInstanceOf(PackStore.Done.class);
            assertThat(r.hasProposal()).isFalse();
            assertThat(r.getBody()).isEqualTo("{\"unit\":\"companies\",\"value\":1}");
            assertThat(store.limits(TENANT, CONSOLE)).containsEntry("open-room", 1);
        }

        @Test
        @DisplayName("A number below one or above the gateway's own, a missing number, a text, a removed item, a "
                + "changed item, a short reason or another door are refused")
        void refused() {
            approveFinance();
            IntentPackItemEntity r = row(CONSOLE, "LIMIT", "open-room");
            for (Integer bad : new Integer[]{0, -1, 11, null}) {
                PackStore.Result res = edit(r, bad);
                assertThat(res).as("%s", bad).isEqualTo(new PackStore.Refused(PackStore.LIMIT_REFUSED,
                        List.of("The limit must be a whole number from 1 to 10, the most this gateway allows.")));
            }
            assertThat(r.hasProposal()).isFalse();
            IntentPackItemEntity text = row(CONSOLE, "WORDING", "line-read");
            assertThat(store.editLimit(TENANT, CONSOLE, text.getId(), text.getVersion(), 2, WHY, "s", "n", "r"))
                    .isEqualTo(new PackStore.Refused(PackStore.NOT_LIMIT));
            assertThat(store.editLimit(TENANT, CONSOLE, r.getId(), r.getVersion() + 5, 2, WHY, "s", "n", "r"))
                    .isInstanceOf(PackStore.Conflict.class);
            assertThat(store.editLimit(TENANT, CONSOLE, r.getId(), r.getVersion(), 2, "short", "s", "n", "r"))
                    .isInstanceOf(PackStore.Invalid.class);
            assertThat(store.editLimit(TENANT, "other-door", r.getId(), r.getVersion(), 2, WHY, "s", "n", "r"))
                    .isInstanceOf(PackStore.NotFound.class);
            assertThat(store.editLimit("other-tenant", CONSOLE, r.getId(), r.getVersion(), 2, WHY, "s", "n", "r"))
                    .isInstanceOf(PackStore.NotFound.class);
            assertThat(store.editLimit(TENANT, CONSOLE, null, 0, 2, WHY, "s", "n", "r"))
                    .isInstanceOf(PackStore.NotFound.class);
            r.setStatus(IntentPackItemEntity.RETIRED);
            assertThat(edit(r, 2)).isEqualTo(new PackStore.Refused(PackStore.RETIRED_ITEM));
        }

        @Test
        @DisplayName("A waiting edit is checked again when approved, alone or with several: the gateway's own may "
                + "have been lowered since")
        void approvalChecksAgain() {
            approveFinance();
            IntentPackItemEntity r = row(CONSOLE, "LIMIT", "calls-per-value");
            assertThat(edit(r, 20)).isInstanceOf(PackStore.Done.class);
            com.ws.wsAgenticSecurityGateway.intent.IntentProperties lower =
                    new com.ws.wsAgenticSecurityGateway.intent.IntentProperties();
            lower.setPerTargetCalls(10);
            store = new PackStore(items, history, files, labels, audit, direct(), clock, true,
                    PackValidator.Ceilings.of(lower), (tenant, n) -> PackToolFacts.Declared.NO_MONEY);
            String why = "The limit must be a whole number from 1 to 10, the most this gateway allows.";
            assertThat(approve(r)).isEqualTo(new PackStore.Refused(PackStore.LIMIT_REFUSED, List.of(why)));
            PackStore.Done several = (PackStore.Done) store.approveAll(TENANT, CONSOLE, seen(CONSOLE), REASON,
                    "sub-admin", "Admin A", "req-x");
            assertThat(several.changed()).isEmpty();
            assertThat(several.skipped()).containsEntry(r.getTitle(), why);
            assertThat(r.getBody()).isEqualTo("{\"unit\":\"calls\",\"value\":30}");
            assertThat(store.dropEdit(TENANT, CONSOLE, r.getId(), r.getVersion(), WHY, "s", "n", "r"))
                    .isInstanceOf(PackStore.Done.class);
            assertThat(r.hasProposal()).isFalse();
        }
    }

    PackStore withFacts(java.util.function.BiFunction<String, PackFile.Need, PackToolFacts.Declared> declared) {
        return new PackStore(items, history, files, labels, audit, direct(), clock, true,
                PackValidator.Ceilings.of(new com.ws.wsAgenticSecurityGateway.intent.IntentProperties()), declared);
    }

    Map<UUID, Long> seen(String door) {
        Map<UUID, Long> seen = new LinkedHashMap<>();
        rows.values().stream().filter(r -> r.getDoorClientId().equals(door)).forEach(r -> seen.put(r.getId(),
                r.getVersion()));
        return seen;
    }

    PackStore.Result install(String door, String pack) {
        return store.install(TENANT, door, pack, REASON, "sub-admin", "Admin A", "req-1");
    }

    PackStore.Result approve(IntentPackItemEntity r) {
        return store.approve(TENANT, r.getDoorClientId(), r.getId(), r.getVersion(), REASON, "sub-admin", "Admin A",
                "req-2");
    }

    /** Finance installed on the console, its labels approved, and every item approved. */
    // ── The door's words (build order step 52) ───────────────────────────────────────────────────────────────

    @Test
    @DisplayName("A door reads its pack's wording once it is in force; drafts, other doors and tenants, and a removed "
            + "pack read the neutral words")
    void wordingInForceOnly() {
        assertThat(store.wording(TENANT, CONSOLE)).isSameAs(Wording.NEUTRAL);
        install(CONSOLE, "finance");
        Wording drafted = store.wording(TENANT, CONSOLE);
        assertThat(drafted.pack()).isEqualTo("finance");
        for (WordingKey k : WordingKey.values()) {
            assertThat(drafted.has(k)).as("a draft: " + k.key()).isFalse();
        }
        assertThat(drafted.reason(ReasonCode.MORE_CALLS_NEEDED).text()).isEqualTo("this request needs more steps");
        store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r");

        approveFinance(); // installed again and approved
        Wording w = store.wording(TENANT, CONSOLE);
        Wording finance = FinanceWording.get();
        for (WordingKey k : WordingKey.values()) {
            assertThat(w.has(k)).as(k.key()).isTrue();
            assertThat(w.text(k, java.util.Map.of("found", "a", "asked", "b", "limit", 2, "tried", "F", "named", "T")))
                    .as(k.key()).isEqualTo(finance.text(k, java.util.Map.of("found", "a", "asked", "b", "limit", 2,
                            "tried", "F", "named", "T")));
        }
        assertThat(w.calls()).isEqualTo("lookups");
        assertThat(w.call()).isEqualTo("lookup");
        assertThat(store.wording(TENANT, CONSOLE)).as("read again: the same words").isSameAs(w);
        assertThat(store.wording(TENANT, "helpdesk-app")).as("another door").isSameAs(Wording.NEUTRAL);
        assertThat(store.wording("another-tenant", CONSOLE)).as("another tenant").isSameAs(Wording.NEUTRAL);
        assertThat(store.wording(TENANT, null)).isSameAs(Wording.NEUTRAL);
        assertThat(store.wording(null, CONSOLE)).isSameAs(Wording.NEUTRAL);

        store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r2");
        assertThat(store.wording(TENANT, CONSOLE).has(WordingKey.CALLS)).as("removed").isFalse();
        assertThat(store.wording(TENANT, CONSOLE).calls()).isEqualTo("steps");
    }

    @Test
    @DisplayName("Build order step 75: a door's suggestions are those its pack has in force, in the pack's order, and a "
            + "message is one only word for word; drafts, other doors and tenants, and a removed pack have none")
    void suggestionsInForceOnly() {
        String research = "Research AAPL: latest price, key financials and recent news";
        assertThat(store.suggestions(TENANT, CONSOLE)).isEmpty();
        install(CONSOLE, "finance");
        assertThat(store.suggestions(TENANT, CONSOLE)).as("drafts").isEmpty();
        assertThat(store.suggestionFor(TENANT, CONSOLE, research)).isEmpty();
        store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r");

        approveFinance();
        List<PackStore.Suggestion> in = store.suggestions(TENANT, CONSOLE);
        assertThat(in).extracting(PackStore.Suggestion::key)
                .containsExactly("research-one", "compare-two", "latest-news", "price-check");
        assertThat(in.get(0)).isEqualTo(new PackStore.Suggestion("research-one", "Research one company", research,
                "Reads data on one company"));
        assertThat(store.suggestions(TENANT, CONSOLE)).as("read again: the same list").isSameAs(in);
        assertThat(store.suggestionFor(TENANT, CONSOLE, research)).contains(in.get(0));
        assertThat(store.suggestionFor(TENANT, CONSOLE, research.toLowerCase())).as("word for word").isEmpty();
        assertThat(store.suggestionFor(TENANT, CONSOLE, research + " ")).isEmpty();
        assertThat(store.suggestionFor(TENANT, CONSOLE, null)).isEmpty();
        assertThat(store.suggestions(TENANT, "helpdesk-app")).as("another door").isEmpty();
        assertThat(store.suggestions("another-tenant", CONSOLE)).as("another tenant").isEmpty();
        assertThat(store.suggestions(TENANT, null)).isEmpty();
        assertThat(store.suggestions(null, CONSOLE)).isEmpty();

        store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r2");
        assertThat(store.suggestions(TENANT, CONSOLE)).as("removed").isEmpty();

        approveFinance();
        when(items.findByTenant(TENANT)).thenThrow(new IllegalStateException("connection refused"));
        store.forget(TENANT);
        assertThat(store.suggestions(TENANT, CONSOLE)).as("never fails").isEmpty();
    }

    @Test
    @DisplayName("Build order step 78: a door's aliases are those its pack has in force; drafts, a removed pack, another "
            + "door and another tenant give none")
    void aliasesInForceOnly() {
        assertThat(store.kinds(TENANT, CONSOLE).aliases().kinds()).isEmpty();
        install(CONSOLE, "finance");
        assertThat(store.kinds(TENANT, CONSOLE).alias("company", "Alphabet")).as("drafts").isEmpty();
        // Everything approved but one alias: the others give their values, the draft gives nothing.
        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol"),
                sendReport(LabelStatus.APPROVED)), List.of()));
        Map<UUID, Long> seen = new LinkedHashMap<>();
        rows.values().stream().filter(r -> r.getDoorClientId().equals(CONSOLE)
                        && !(r.getSection().equals("ALIAS") && r.getItemKey().equals("company-googl")))
                .forEach(r -> seen.put(r.getId(), r.getVersion()));
        assertThat(store.approveAll(TENANT, CONSOLE, seen, REASON, "sub-admin", "Admin A", "req-a"))
                .isInstanceOf(PackStore.Done.class);
        com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds partly = store.kinds(TENANT, CONSOLE);
        assertThat(partly.alias("company", "Microsoft")).contains("MSFT");
        assertThat(partly.alias("company", "Alphabet")).as("its alias is still a draft").isEmpty();
        assertThat(partly.alias("company", "GOOGL")).isEmpty();
        store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r");

        approveFinance();
        com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds k = store.kinds(TENANT, CONSOLE);
        assertThat(k.alias("company", "Alphabet")).contains("GOOGL");
        assertThat(k.alias("company", "the coca cola")).isEmpty();
        assertThat(k.alias("company", "Coca Cola")).contains("KO");
        assertThat(k.aliases()).as("all of the pack's aliases").isEqualTo(
                com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds.finance().aliases());
        assertThat(store.kinds(TENANT, "helpdesk-app").aliases().kinds()).as("another door").isEmpty();
        assertThat(store.kinds("another-tenant", CONSOLE).aliases().kinds()).as("another tenant").isEmpty();

        store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r2");
        assertThat(store.kinds(TENANT, CONSOLE).alias("company", "Alphabet")).as("removed").isEmpty();
    }

    @Test
    @DisplayName("Build order step 79: a door's directions are those its pack's change actions in force give words "
            + "for; drafts, a removed pack, another door and another tenant give none")
    void directionsInForceOnly() {
        assertThat(store.kinds(TENANT, CONSOLE).directions()).isEmpty();
        install(CONSOLE, "finance");
        assertThat(store.kinds(TENANT, CONSOLE).directions()).as("drafts").isEmpty();
        approveFinance();
        assertThat(store.kinds(TENANT, CONSOLE).directions()).containsExactly("BUY", "SELL")
                .isEqualTo(com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds.finance().directions());
        assertThat(store.kinds(TENANT, CONSOLE).direction(" sell ")).contains("SELL");
        assertThat(store.kinds(TENANT, "helpdesk-app").directions()).as("another door").isEmpty();
        assertThat(store.kinds("another-tenant", CONSOLE).directions()).as("another tenant").isEmpty();
        store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r");
        assertThat(store.kinds(TENANT, CONSOLE).directions()).as("removed").isEmpty();
    }

    @Test
    @DisplayName("Build order step 101: a door's tools that move money are those its pack's actions in force that move "
            + "money rely on; drafts, a removed pack, another door and another tenant give none")
    void moneyToolsInForceOnly() {
        assertThat(store.kinds(TENANT, CONSOLE).moneyTools()).isEmpty();
        install(CONSOLE, "finance");
        assertThat(store.kinds(TENANT, CONSOLE).moneyTools()).as("drafts").isEmpty();
        approveFinance();
        com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds k = store.kinds(TENANT, CONSOLE);
        assertThat(k.moneyTools()).containsExactly("broker_place_order");
        assertThat(k.movesMoney("broker_place_order")).isTrue();
        assertThat(k.movesMoney("broker_market_data")).as("a read the pack names").isFalse();
        assertThat(k.movesMoney(null)).isFalse();
        assertThat(k.withAliases(k.aliases()).moneyTools()).as("kept with other aliases")
                .containsExactly("broker_place_order");
        assertThat(store.kinds(TENANT, "helpdesk-app").moneyTools()).as("another door").isEmpty();
        assertThat(store.kinds("another-tenant", CONSOLE).moneyTools()).as("another tenant").isEmpty();
        store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r");
        assertThat(store.kinds(TENANT, CONSOLE).moneyTools()).as("removed").isEmpty();
    }

    @Test
    @DisplayName("A door's tools are named by the changes its pack has in force through them, never by a look-up or a "
            + "send; drafts, a removed pack, another door and another tenant name none")
    void changeToolsInForceOnly() {
        assertThat(store.kinds(TENANT, CONSOLE).changeTools()).isEmpty();
        install(CONSOLE, "finance");
        assertThat(store.kinds(TENANT, CONSOLE).changeTools()).as("drafts").isEmpty();
        approveFinance();
        com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds k = store.kinds(TENANT, CONSOLE);
        assertThat(k.changeTools()).isEqualTo(Map.of("broker_place_order", "order"));
        assertThat(k.changeThrough("broker_place_order")).contains("order");
        assertThat(k.changeThrough("broker_send_report")).as("a send the pack names").isEmpty();
        assertThat(store.kinds(TENANT, "helpdesk-app").changeTools()).as("another door").isEmpty();
        assertThat(store.kinds("another-tenant", CONSOLE).changeTools()).as("another tenant").isEmpty();
        store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r");
        assertThat(store.kinds(TENANT, CONSOLE).changeTools()).as("removed").isEmpty();
    }

    @Test
    @DisplayName("A tool two of a pack's changes go through is named by neither, so a card never names the wrong one; "
            + "a change that isn't in force, or whose tools can't be read, names none")
    void changeToolsNamedByOneChange() {
        PackStore.DoorPack p = new PackStore.DoorPack("desk", "support", 1, List.of(
                action("refund", "CHANGE", PackStore.State.IN_FORCE, "create_refund", "adjust"),
                action("credit", "CHANGE", PackStore.State.IN_FORCE, "adjust", "add_credit"),
                action("credit-again", "CHANGE", PackStore.State.IN_FORCE, "adjust"),
                action("cancel", "CHANGE", PackStore.State.DRAFT, "cancel_order"),
                action("look-up", "READ", PackStore.State.IN_FORCE, "get_payment"),
                action("reply", "SEND", PackStore.State.IN_FORCE, "reply_to_ticket"),
                item("ACTION", "close", "not json", PackStore.State.IN_FORCE),
                item("FORM", "refund", "{\"effect\":\"CHANGE\"}", PackStore.State.IN_FORCE)));
        assertThat(PackStore.changeToolsInForce(p))
                .isEqualTo(Map.of("billing_create_refund", "refund", "billing_add_credit", "credit"));
        assertThat(PackStore.changeToolsInForce(new PackStore.DoorPack("desk", null, null, List.of()))).isEmpty();
    }

    /** One of a pack's actions, relying on these tools of the billing server. */
    private static PackStore.ItemView action(String key, String effect, PackStore.State state, String... tools) {
        List<String> needs = new ArrayList<>();
        for (String tool : tools) {
            needs.add("{\"protocol\":\"MCP\",\"owner\":\"billing\",\"key\":\"" + tool + "\"}");
        }
        IntentPackItemEntity row = IntentPackItemEntity.builder().id(UUID.randomUUID()).section("ACTION").itemKey(key)
                .body("{\"effect\":\"" + effect + "\"}").needs("[" + String.join(",", needs) + "]").build();
        return new PackStore.ItemView(row, PackSection.ACTION, state, null, null, false, null, List.of(),
                List.of(), null, null, null, List.of());
    }

    @Test
    @DisplayName("Build order step 114: a door's plans are those its pack has in force, each step asking for what its "
            + "request form reads, and each form is a step of its own; drafts, a removed pack, another door and "
            + "another tenant give none")
    void plansInForceOnly() {
        assertThat(store.plans(TENANT, CONSOLE)).isEqualTo(DoorPlans.NONE);
        install(CONSOLE, "finance");
        assertThat(store.plans(TENANT, CONSOLE)).as("drafts").isEqualTo(DoorPlans.NONE);
        approveFinance();
        DoorPlans in = store.plans(TENANT, CONSOLE);
        List<DoorPlans.Field> companies = List.of(new DoorPlans.Field("target", "company", "is", 10, "Companies", null,
                List.of()));
        List<DoorPlans.Field> address = List.of(new DoorPlans.Field("recipient", "email-address", "as typed", 1,
                "Send to", null, List.of()));
        assertThat(in.plans()).singleElement().satisfies(p -> {
            assertThat(p.key()).isEqualTo("board-summary");
            assertThat(p.title()).isEqualTo("Board summary");
            assertThat(p.phrases()).contains("board summary", "summary for the board");
            assertThat(p.steps()).containsExactly(
                    new DoorPlans.Step("read", "look-up", "Look up these companies", false, companies),
                    new DoorPlans.Step("send", "send", "Email the summary", true, address));
            assertThat(p.phrases()).as("each asks for its plan").allSatisfy(w -> assertThat(in.askedFor(w)).isSameAs(p));
        });
        assertThat(in.steps()).containsOnly(
                Map.entry("read", new DoorPlans.Step("read", "look-up", "Look up companies", false, companies)),
                Map.entry("send", new DoorPlans.Step("send", "send", "Send a report", false, address)),
                Map.entry("change", new DoorPlans.Step("change", "order", "Place an order", false, List.of(
                        new DoorPlans.Field("target", "company", "is", DoorPlans.MOST_NAMED, "Company", null,
                                List.of()),
                        new DoorPlans.Field("direction", null, "exactly", 1, "Buy or sell", null,
                                List.of("BUY", "SELL")),
                        new DoorPlans.Field("quantity", "shares", "exactly", 1, "Shares", null, List.of())))));
        assertThat(store.plans(TENANT, CONSOLE)).as("read again: the same").isSameAs(in);
        assertThat(store.plans(TENANT, "helpdesk-app")).as("another door").isEqualTo(DoorPlans.NONE);
        assertThat(store.plans("another-tenant", CONSOLE)).as("another tenant").isEqualTo(DoorPlans.NONE);
        assertThat(store.plans(TENANT, null)).isEqualTo(DoorPlans.NONE);
        assertThat(store.plans(null, CONSOLE)).isEqualTo(DoorPlans.NONE);

        store.remove(TENANT, CONSOLE, REASON, "sub-admin", "Admin A", "r2");
        assertThat(store.plans(TENANT, CONSOLE)).as("removed").isEqualTo(DoorPlans.NONE);

        approveFinance();
        when(items.findByTenant(TENANT)).thenThrow(new IllegalStateException("connection refused"));
        store.forget(TENANT);
        assertThat(store.plans(TENANT, CONSOLE)).as("never fails").isEqualTo(DoorPlans.NONE);
    }

    @Test
    @DisplayName("Build order step 114: a plan is offered only while every request form its steps use is in force: it "
            + "waits for them, stops with one of them and comes back by itself")
    void plansWaitForTheirForms() {
        install(CONSOLE, "finance");
        PackStore.ItemView draft = view(CONSOLE, "PLAN", "board-summary");
        assertThat(draft.dependsOn()).containsExactly("FORM/research", "FORM/send");
        assertThat(draft.waitsFor()).isEqualTo("Research on companies");
        assertThat(draft.waitsForSection()).isEqualTo(PackSection.FORM);
        assertThat(draft.waitsForKey()).isEqualTo("research");
        assertThat(approve(row(CONSOLE, "PLAN", "board-summary"))).isEqualTo(new PackStore.Refused("Approve "
                + "\"Research on companies\" first. A plan is offered only while the request forms its steps use are "
                + "in force."));

        approveFinance();
        assertThat(view(CONSOLE, "PLAN", "board-summary").state()).isEqualTo(PackStore.State.IN_FORCE);
        assertThat(store.plans(TENANT, CONSOLE).plans()).hasSize(1);

        // The report tool changed beyond its wording: its form stops, and the plan with it; research goes on.
        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol")),
                List.of(sendReport(LabelStatus.STALE))));
        store.forget(TENANT);
        PackStore.ItemView stopped = view(CONSOLE, "PLAN", "board-summary");
        assertThat(stopped.state()).isEqualTo(PackStore.State.SUSPENDED);
        assertThat(stopped.cause()).isEqualTo(PackStore.FORM_NOT_IN_FORCE);
        assertThat(stopped.causeText()).isEqualTo("One of its steps uses the request form \"A report sent\", which "
                + "isn't in force now, so this plan isn't offered.");
        assertThat(store.plans(TENANT, CONSOLE).plans()).isEmpty();
        assertThat(store.plans(TENANT, CONSOLE).steps()).containsOnlyKeys("read", "change");
        assertThat(store.upkeep(TENANT)[0]).as("the send's approval, action and form, and the plan").isEqualTo(4);

        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol"),
                sendReport(LabelStatus.APPROVED)), List.of()));
        clock.move(60);
        assertThat(store.upkeep(TENANT)[1]).as("all four are back").isEqualTo(4);
        assertThat(events.get(events.size() - 1).getKind()).isEqualTo("RESUMED");
        assertThat(events).filteredOn(e -> e.getReason() != null && e.getReason()
                .equals("The request forms its steps use are in force again.")).hasSize(1);
        assertThat(store.plans(TENANT, CONSOLE).plans()).hasSize(1);
    }

    @Test
    @DisplayName("Reading a door's words never fails a step: when the store can't be read, the neutral words")
    void wordingNeverFails() {
        approveFinance();
        when(items.findByTenant(TENANT)).thenThrow(new IllegalStateException("connection refused"));
        store.forget(TENANT);
        assertThat(store.wording(TENANT, CONSOLE)).isSameAs(Wording.NEUTRAL);
    }

    /** Approves a door's kinds of value: its request forms read only while their kinds are in force (step 61). */
    void approveKinds(String door) {
        rows.values().stream().filter(r -> r.getDoorClientId().equals(door) && r.getSection().equals("KIND"))
                .toList().forEach(r -> assertThat(approve(r)).as(r.getItemKey()).isInstanceOf(PackStore.Done.class));
    }

    void approveFinance() {
        install(CONSOLE, "finance");
        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol"),
                sendReport(LabelStatus.APPROVED)), List.of()));
        Map<UUID, Long> seen = new LinkedHashMap<>();
        rows.values().stream().filter(r -> r.getDoorClientId().equals(CONSOLE))
                .forEach(r -> seen.put(r.getId(), r.getVersion()));
        PackStore.Result r = store.approveAll(TENANT, CONSOLE, seen, REASON, "sub-admin", "Admin A", "req-9");
        assertThat(((PackStore.Done) r).changed()).hasSize(137);
    }

    IntentPackItemEntity row(String door, String section, String key) {
        return rows.values().stream().filter(r -> r.getDoorClientId().equals(door) && r.getSection().equals(section)
                && r.getItemKey().equals(key)).findFirst().orElseThrow();
    }

    PackStore.ItemView view(String door, String section, String key) {
        return store.door(TENANT, door).items().stream().filter(i -> i.section().name().equals(section)
                && i.row().getItemKey().equals(key)).findFirst().orElseThrow();
    }

    static StoredLabel placeOrder(LabelStatus status, String changeKind, String targetArg) {
        return new StoredLabel(UUID.nameUUIDFromBytes("order".getBytes()), TENANT, "MCP", "broker", "place_order", 1,
                status, LabelRiskTier.HIGH, new ToolLabel(CapabilityType.TOOL, "broker_place_order", ToolEffect.WRITE,
                targetArg, false, "side", "quantity", null, false, "Paper broker."), "mcp.tool/1", ORDER_PIN,
                "pack:finance/1", "Automatic development setup", Instant.parse("2026-12-20T04:00:00Z"), "ok",
                "endpoint-s256", "http://127.0.0.1:11010", changeKind, null);
    }

    static StoredLabel sendReport(LabelStatus status) {
        return new StoredLabel(UUID.nameUUIDFromBytes("send".getBytes()), TENANT, "MCP", "broker", "send_report", 1,
                status, LabelRiskTier.HIGH, new ToolLabel(CapabilityType.TOOL, "broker_send_report", ToolEffect.SEND,
                "symbol", false, null, null, "to", false, "Report."), "mcp.tool/1", SEND_PIN, "pack:finance/1",
                "Automatic development setup", Instant.parse("2026-12-20T04:00:00Z"), "ok", "endpoint-s256",
                "http://127.0.0.1:11010");
    }

    static StoredLabel tool(String owner, String key, String pin, ToolEffect effect) {
        return new StoredLabel(UUID.nameUUIDFromBytes(key.getBytes()), TENANT, "MCP", owner, key, 1,
                LabelStatus.APPROVED, LabelRiskTier.MEDIUM, new ToolLabel(CapabilityType.TOOL, owner + "_" + key,
                effect, "ticket", false, null, effect == ToolEffect.WRITE ? "amount" : null,
                effect == ToolEffect.SEND ? "to" : null, false, "Help desk."), "mcp.tool/1", pin, "pack:test/1",
                "admin", Instant.parse("2026-12-20T04:00:00Z"), "ok", "e", "http://127.0.0.1:9");
    }

    static StoredLabel withStatus(StoredLabel s, LabelStatus status, String changeKind) {
        return new StoredLabel(s.id(), s.tenant(), s.protocol(), s.owner(), s.key(), s.version(), status, s.riskTier(),
                s.label(), s.pinFormat(), s.pin(), s.source(), s.approvedBy(), s.approvedAt(), s.reason(),
                s.endpointS256(), s.endpointOrigin(), changeKind, null);
    }

    static StoredLabel withNoteAndPin(StoredLabel s, String note, String pin) {
        ToolLabel l = s.label();
        ToolLabel renoted = new ToolLabel(l.type(), l.name(), l.effect(), l.targetArg(), l.targetIsList(), l.sideArg(),
                l.quantityArg(), l.recipientArg(), l.outsideContent(), note);
        return new StoredLabel(s.id(), s.tenant(), s.protocol(), s.owner(), s.key(), s.version() + 1, s.status(),
                s.riskTier(), renoted, s.pinFormat(), pin, s.source(), s.approvedBy(), s.approvedAt(), s.reason(),
                s.endpointS256(), s.endpointOrigin(), s.changeKind(), s.changedParts());
    }

    static TransactionOperations direct() {
        return new TransactionOperations() {
            @Override
            public <T> T execute(TransactionCallback<T> action) {
                return action.doInTransaction(new SimpleTransactionStatus());
            }
        };
    }

    /** A clock the test moves. */
    static final class MovingClock extends Clock {
        private Instant now;

        MovingClock(Instant start) {
            this.now = start;
        }

        void move(long seconds) {
            now = now.plusSeconds(seconds);
        }

        java.time.LocalDateTime now() {
            return java.time.LocalDateTime.ofInstant(now, ZoneOffset.UTC);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    @Test
    @DisplayName("Build order step 64: a part read by one form in force names its action; by several, or by a form "
            + "with none, it names none")
    void soleActions() {
        Map<String, java.util.Set<String>> byPart = new java.util.LinkedHashMap<>();
        byPart.put("read", java.util.Set.of("look-up"));
        byPart.put("change", new java.util.LinkedHashSet<>(List.of("rebook", "cancel")));
        byPart.put("send", java.util.Set.of(""));
        assertThat(PackStore.soleActions(byPart)).isEqualTo(Map.of("read", "look-up"));
        assertThat(PackStore.soleActions(Map.of())).isEmpty();
        assertThat(new PackStore.DoorForms(java.util.Set.of("read"), "p").actions()).isEmpty();
        assertThat(new PackStore.DoorForms(null, null, null)).isEqualTo(new PackStore.DoorForms(java.util.Set.of(),
                null, Map.of()));
    }

    private static PackStore.ItemView item(String section, String key, String body, PackStore.State state) {
        IntentPackItemEntity row = IntentPackItemEntity.builder().id(UUID.randomUUID()).section(section).itemKey(key)
                .body(body).build();
        return new PackStore.ItemView(row, PackSection.valueOf(section), state, null, null, false, null, List.of(),
                List.of(), null, null, null, List.of());
    }

    @Test
    @DisplayName("Build order step 65: the fingerprint of what a door reads with covers its pack and the forms and "
            + "kinds in force, in any order; other items and items not in force don't count")
    void readingDigest() {
        PackStore.ItemView form = item("FORM", "rebook", "{\"part\":\"change\",\"action\":\"rebook\"}",
                PackStore.State.IN_FORCE);
        PackStore.ItemView kind = item("KIND", "flight", "{\"shape\":\"AA 999\"}", PackStore.State.IN_FORCE);
        String base = PackStore.readingDigest(new PackStore.DoorPack("desk", "travel", 2, List.of(form, kind)));
        assertThat(base).matches("[A-Za-z0-9_-]{43}");
        assertThat(PackStore.readingDigest(new PackStore.DoorPack("other-door", "travel", 2, List.of(kind, form))))
                .as("the same items in another order, at another door").isEqualTo(base);
        assertThat(PackStore.readingDigest(new PackStore.DoorPack("desk", "travel", 2, List.of(form, kind,
                item("WORDING", "reason", "{}", PackStore.State.IN_FORCE),
                item("ACTION", "rebook", "{}", PackStore.State.DRAFT),
                item("FORM", "cancel", "{\"part\":\"change\"}", PackStore.State.DRAFT),
                item("KIND", "seat", "{}", PackStore.State.SUSPENDED))))).as("only forms, kinds and actions in force")
                .isEqualTo(base);
        // Build order step 67: the reader reads an action's words for what the person asked not to be done, so an
        // action in force is part of what a door reads with.
        assertThat(PackStore.readingDigest(new PackStore.DoorPack("desk", "travel", 2, List.of(form, kind,
                item("ACTION", "rebook", "{}", PackStore.State.IN_FORCE))))).as("an action in force")
                .isNotEqualTo(base);
        assertThat(PackStore.readingDigest(new PackStore.DoorPack("desk", "travel", 2, List.of(form,
                item("KIND", "flight", "{\"shape\":\"AA 9999\"}", PackStore.State.IN_FORCE))))).as("a kind changed")
                .isNotEqualTo(base);
        assertThat(PackStore.readingDigest(new PackStore.DoorPack("desk", "travel", 2, List.of(form))))
                .as("a kind no longer in force").isNotEqualTo(base);
        assertThat(PackStore.readingDigest(new PackStore.DoorPack("desk", "travel", 2, List.of(form, kind,
                item("FORM", "cancel", "{\"part\":\"change\"}", PackStore.State.IN_FORCE))))).as("a form added")
                .isNotEqualTo(base);
        assertThat(PackStore.readingDigest(new PackStore.DoorPack("desk", "travel", 3, List.of(form, kind))))
                .as("another version of the pack").isNotEqualTo(base);
        assertThat(PackStore.readingDigest(new PackStore.DoorPack("desk", "support", 2, List.of(form, kind))))
                .as("another pack").isNotEqualTo(base);
        assertThat(PackStore.readingDigest(new PackStore.DoorPack("desk", "travel", 2, List.of(
                item("FORM", "flight", "{\"shape\":\"AA 999\"}", PackStore.State.IN_FORCE), kind))))
                .as("the same body under another section").isNotEqualTo(PackStore.readingDigest(new PackStore.DoorPack(
                        "desk", "travel", 2, List.of(item("KIND", "flight", "{\"shape\":\"AA 999\"}",
                                PackStore.State.IN_FORCE), kind))));
    }

    @Test
    @DisplayName("Build order step 67: a door's action words are each direction's words and the action's own words, from "
            + "actions in force only; an action that can't be read gives none")
    void actionCues() {
        PackStore.ItemView change = item("ACTION", "rebook", "{\"effect\":\"CHANGE\",\"directions\":{\"EARLIER\":"
                + "[\"Move Up\",\" bring forward \"],\"LATER\":[\"postpone\"]},\"words\":[\"rebook\",\"\",7]}",
                PackStore.State.IN_FORCE);
        PackStore.ItemView send = item("ACTION", "notify", "{\"effect\":\"SEND\",\"words\":[\"email\"]}",
                PackStore.State.IN_FORCE);
        List<PackStore.ActionCue> cues = PackStore.actionCues(new PackStore.DoorPack("desk", "travel", 2, List.of(
                change, send,
                item("ACTION", "cancel", "{\"effect\":\"CHANGE\",\"words\":[\"cancel\"]}", PackStore.State.DRAFT),
                item("ACTION", "odd", "{\"effect\":\"DELETE\",\"words\":[\"drop\"]}", PackStore.State.IN_FORCE),
                item("ACTION", "broken", "{not json", PackStore.State.IN_FORCE),
                item("FORM", "rebook", "{\"part\":\"change\",\"words\":[\"form\"]}", PackStore.State.IN_FORCE))));
        assertThat(cues).containsExactly(
                new PackStore.ActionCue("move up", Clause.Effect.CHANGE, "EARLIER", "rebook"),
                new PackStore.ActionCue("bring forward", Clause.Effect.CHANGE, "EARLIER", "rebook"),
                new PackStore.ActionCue("postpone", Clause.Effect.CHANGE, "LATER", "rebook"),
                new PackStore.ActionCue("rebook", Clause.Effect.CHANGE, null, "rebook"),
                new PackStore.ActionCue("email", Clause.Effect.SEND, null, "notify"));
        assertThat(PackStore.actionCues(null)).isEmpty();
    }

    @Test
    @DisplayName("Build order step 67: the finance config pack's actions give the reader their words once in force")
    void financeActionCues() {
        install(CONSOLE, "finance");
        assertThat(store.forms(TENANT, CONSOLE).cues()).as("nothing in force yet").isEmpty();
        approveFinance();
        List<PackStore.ActionCue> cues = store.forms(TENANT, CONSOLE).cues();
        assertThat(cues).extracting(PackStore.ActionCue::phrase).contains("sell", "buy", "purchase", "email");
        assertThat(cues).filteredOn(c -> c.phrase().equals("sell")).singleElement()
                .satisfies(c -> assertThat(c.effect()).isEqualTo(Clause.Effect.CHANGE))
                .satisfies(c -> assertThat(c.direction()).isEqualTo("SELL"));
        assertThat(store.forms(TENANT, DESK).cues()).as("a door with no pack").isEmpty();
    }

    @Test
    @DisplayName("Build order step 65: a door's forms carry the fingerprint of what it reads with, which moves when an "
            + "admin approves a kind or a form there and stays put otherwise")
    void formsCarryTheDigest() {
        install(CONSOLE, "finance");
        String installed = store.forms(TENANT, CONSOLE).digest();
        assertThat(installed).matches("[A-Za-z0-9_-]{43}");
        approveKinds(CONSOLE);
        String kinds = store.forms(TENANT, CONSOLE).digest();
        assertThat(kinds).isNotEqualTo(installed);
        assertThat(approve(row(CONSOLE, "FORM", "research"))).isInstanceOf(PackStore.Done.class);
        String research = store.forms(TENANT, CONSOLE).digest();
        assertThat(research).isNotEqualTo(kinds).isEqualTo(store.forms(TENANT, CONSOLE).digest())
                .isEqualTo(PackStore.readingDigest(store.door(TENANT, CONSOLE)));
        assertThat(store.forms(TENANT, DESK).digest()).as("a door with no pack").isNull();
        assertThat(PackStore.DoorForms.NONE.digest()).isNull();
    }
}
