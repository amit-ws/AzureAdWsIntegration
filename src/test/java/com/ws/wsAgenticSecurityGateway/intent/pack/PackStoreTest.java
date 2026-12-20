package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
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
        files = new PackFiles(List.of(PackFile.read(PackFileTest.finance()), PackFile.read(PackFileTest.supportDesk())));
        store = new PackStore(items, history, files, labels, audit, direct(), clock, true);
    }

    // ── Installing ──────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("Installing drafts every item; nothing is read at the door until items are approved")
    void installDraftsEverything() {
        PackStore.Result r = install(CONSOLE, "finance");
        assertThat(r).isInstanceOf(PackStore.Done.class);
        assertThat(((PackStore.Done) r).changed()).hasSize(38);
        assertThat(rows.values()).allSatisfy(row -> {
            assertThat(row.getStatus()).isEqualTo(IntentPackItemEntity.DRAFT);
            assertThat(row.getVersion()).isEqualTo(1L);
            assertThat(row.getSource()).isEqualTo("pack:finance/3");
            assertThat(row.getBound()).isNull();
            assertThat(row.getReason()).isEqualTo(REASON);
            assertThat(row.getChangedBy()).isEqualTo("sub-admin");
        });
        assertThat(events).hasSize(38).allSatisfy(e -> assertThat(e.getKind()).isEqualTo("INSTALLED"));
        verify(audit, times(1)).auditIntentPackChanged(eq(TENANT), eq(CONSOLE), eq("finance"), eq(3), eq("INSTALLED"),
                argThat(l -> l.size() == 38), eq(Map.of()), eq("sub-admin"), eq("Admin A"), eq(REASON), eq("req-1"));

        PackStore.DoorForms forms = store.forms(TENANT, CONSOLE);
        assertThat(forms.any()).isFalse();
        assertThat(forms.pack()).isEqualTo("finance");
        assertThat(store.door(TENANT, CONSOLE).count(PackStore.State.DRAFT)).isEqualTo(38);
    }

    @Test
    @DisplayName("Installing again changes nothing; another pack or version is refused; a bad request is refused")
    void installRefusals() {
        install(CONSOLE, "finance");
        assertThat(install(CONSOLE, "finance")).isInstanceOf(PackStore.Unchanged.class);
        assertThat(events).hasSize(38);
        verify(audit, times(1)).auditIntentPackChanged(any(), any(), any(), anyInt(), any(), any(), any(), any(),
                any(), any(), any());

        assertThat(install(CONSOLE, "support-desk")).isEqualTo(new PackStore.Refused(
                "This door has the finance config pack. Remove it before installing another one."));
        PackFiles v4 = new PackFiles(List.of(PackFile.read(PackFileTest.edit(PackFileTest.finance(),
                root -> root.put("packVersion", 4)))));
        PackStore newer = new PackStore(items, history, v4, labels, audit, direct(), clock, true);
        assertThat(newer.install(TENANT, CONSOLE, "finance", REASON, "sub-admin", "Admin A", "req-2"))
                .isEqualTo(new PackStore.Refused("This door has version 3 of the finance config pack. A pack can't be "
                        + "updated in place yet: remove it, then install version 4."));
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
        assertThat(approve(row(CONSOLE, "FORM", "research"))).isInstanceOf(PackStore.Done.class);
        assertThat(store.forms(TENANT, CONSOLE).parts()).containsExactly("read");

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
                .hasSize(4);
        assertThat(done.changed()).hasSize(34);
        assertThat(store.forms(TENANT, CONSOLE).parts()).containsExactly("send");
        verify(audit).auditIntentPackChanged(eq(TENANT), eq(CONSOLE), eq("finance"), eq(3), eq("APPROVED"),
                argThat(l -> l.size() == 34), eq(done.skipped()), eq("sub-admin"), eq("Admin A"), eq(REASON),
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
        verify(audit).auditIntentPackChanged(eq(TENANT), eq(CONSOLE), eq("finance"), eq(3), eq("REMOVED"),
                argThat(l -> l.size() == 38), eq(Map.of()), eq("sub-admin"), eq("Admin A"), eq(REASON), eq("req-4"));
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
        assertThat(done.changed()).hasSize(15);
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
        assertThat(store.devSeed(TENANT, CONSOLE, "finance")).containsExactly(38, 35);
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
        assertThat(done.skipped()).isEqualTo(Map.of("A note sent", NOTE_MUST_ASK, "Send a note", NOTE_MUST_ASK));
        assertThat(done.changed()).hasSize(13);
        assertThat(store.forms(TENANT, DESK).parts()).containsExactlyInAnyOrder("read", "change");

        // It declares no money after all: everything is approved.
        noteMovesMoney.set(false);
        assertThat(((PackStore.Done) store.approveAll(TENANT, DESK, seen(DESK), REASON, "sub-admin", "Admin A",
                "r")).changed()).hasSize(2);
        assertThat(store.forms(TENANT, DESK).parts()).containsExactlyInAnyOrder("read", "change", "send");

        // It declares money again: the upkeep stops both items, records why once, and they return when it passes.
        noteMovesMoney.set(true);
        clock.move(60);
        int before = events.size();
        assertThat(store.upkeep(TENANT)).containsExactly(2, 0);
        assertThat(events.subList(before, events.size())).hasSize(2).allSatisfy(e -> {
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
        assertThat(store.upkeep(TENANT)).containsExactly(0, 2);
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
        assertThat(view(CONSOLE, "FORM", "research").waitsFor()).isNull();
        assertThat(view(CONSOLE, "FORM", "research").checks()).isEmpty();

        PackStore.Done done = (PackStore.Done) store.approveAll(TENANT, CONSOLE, seen(CONSOLE), REASON, "sub-admin",
                "Admin A", "r");
        assertThat(done.skipped()).isEmpty();
        assertThat(done.changed()).hasSize(38);
        assertThat(view(CONSOLE, "FORM", "order").state()).isEqualTo(PackStore.State.IN_FORCE);
        assertThat(view(CONSOLE, "FORM", "order").waitsFor()).isNull();
        assertThat(view(CONSOLE, "FORM", "order").checks()).as("still flagged: it always asks").hasSize(1);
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
        assertThat(view(CONSOLE, "FORM", "send").waitsFor()).isNull();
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
        assertThat(store.door(TENANT, CONSOLE).items()).hasSize(38).allSatisfy(i -> {
            assertThat(i.canApprove()).isFalse();
            assertThat(i.refusal()).isNotNull().satisfies(f -> assertThat(f.headline()).isEqualTo("Couldn't be checked"));
        });
        assertThat(approve(row(CONSOLE, "FORM", "research"))).isInstanceOf(PackStore.Refused.class);
        assertThat(store.forms(TENANT, CONSOLE).any()).isFalse();
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────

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
    @DisplayName("Reading a door's words never fails a step: when the store can't be read, the neutral words")
    void wordingNeverFails() {
        approveFinance();
        when(items.findByTenant(TENANT)).thenThrow(new IllegalStateException("connection refused"));
        store.forget(TENANT);
        assertThat(store.wording(TENANT, CONSOLE)).isSameAs(Wording.NEUTRAL);
    }

    void approveFinance() {
        install(CONSOLE, "finance");
        labelsNow.set(TenantLabelsFixture.of(List.of(placeOrder(LabelStatus.APPROVED, null, "symbol"),
                sendReport(LabelStatus.APPROVED)), List.of()));
        Map<UUID, Long> seen = new LinkedHashMap<>();
        rows.values().stream().filter(r -> r.getDoorClientId().equals(CONSOLE))
                .forEach(r -> seen.put(r.getId(), r.getVersion()));
        PackStore.Result r = store.approveAll(TENANT, CONSOLE, seen, REASON, "sub-admin", "Admin A", "req-9");
        assertThat(((PackStore.Done) r).changed()).hasSize(38);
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
}
