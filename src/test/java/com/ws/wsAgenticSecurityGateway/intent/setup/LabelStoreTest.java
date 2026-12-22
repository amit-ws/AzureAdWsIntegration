package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ScopeSet;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.orm.ObjectOptimisticLockingFailureException;

import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The label store without a database (engine M3, build order step 34): the deciding copy is read once per refresh,
 * re-read after every change, never kept when a change landed while it was read, and served from the last good read
 * when the database can't be read; a row that isn't a valid label decides nothing; a change that lost a race to
 * another writer changes nothing and says so.
 */
class LabelStoreTest {

    private static final String TENANT = "acme.example";

    private final IntentLabelRepository labels = mock(IntentLabelRepository.class);
    private final IntentReviewEventRepository events = mock(IntentReviewEventRepository.class);

    private LabelStore store(long refreshMs) {
        IntentProperties props = new IntentProperties();
        props.getLabels().setRefreshMs(refreshMs);
        return new LabelStore(labels, events, null, null, props);
    }

    @Test
    @DisplayName("Build order step 41: a label change tells the doors, which list tools again (no tenant: nothing)")
    void forgetTellsTheDoors() {
        LabelStore store = store(5000);
        store.forget(TENANT); // no doors in this test: nothing to tell, and nothing throws
        ListingRefresh refresh = mock(ListingRefresh.class);
        store.setListingRefresh(refresh);
        store.forget(TENANT);
        verify(refresh, times(1)).changed("labels changed");
        store.forget(null);
        verify(refresh, times(1)).changed(any());
    }

    @Test
    @DisplayName("A step with no tenant reads no labels, without touching the database")
    void blankTenant() {
        LabelStore store = store(5000);
        assertThat(store.deciding(null).size()).isZero();
        assertThat(store.deciding(" ").size()).isZero();
        verify(labels, never()).findByWsTenantNameAndStatusIn(any(), anyCollection());
    }

    @Test
    @DisplayName("Build order step 35: where each server or agent was last kept is read with its labels: one address "
            + "per server or agent; two, or a row with none, means none; a change of what a server declares clears "
            + "the copy at once")
    void keptAddresses() {
        IntentCapabilitySnapshotRepository snapshots = mock(IntentCapabilitySnapshotRepository.class);
        when(snapshots.ownerAddresses(TENANT)).thenReturn(List.of(
                new Object[]{"MCP", "one", "a1"}, new Object[]{"MCP", "one", "a1"},
                new Object[]{"MCP", "two", "a1"}, new Object[]{"MCP", "two", "a2"},
                new Object[]{"MCP", "three", "a3"}, new Object[]{"MCP", "three", null},
                new Object[]{"MCP", "four", null}, new Object[]{"MCP", "four", "a4"},
                new Object[]{"A2A", "one", "b1"}));
        when(labels.findByWsTenantNameAndStatusIn(eq(TENANT), anyCollection()))
                .thenReturn(List.of(row("GLOBAL_QUOTE", "APPROVED")));
        IntentProperties props = new IntentProperties();
        props.getLabels().setRefreshMs(60_000);
        LabelStore store = new LabelStore(labels, events, snapshots, null, props);
        LabelStore.TenantLabels t = store.deciding(TENANT);
        assertThat(t.keptAddress("MCP", "one")).contains("a1");
        assertThat(t.keptAddress("A2A", "one")).as("the protocol is part of who it is").contains("b1");
        assertThat(t.keptAddress("MCP", "two")).isEmpty();
        assertThat(t.keptAddress("MCP", "three")).isEmpty();
        assertThat(t.keptAddress("MCP", "four")).isEmpty();
        assertThat(t.keptAddress("MCP", "five")).isEmpty();

        store.onDeclarationsChanged(new com.ws.wsAgenticSecurityGateway.capabilityRegistry.event
                .CapabilitySnapshotChangedEvent(TENANT, "MCP", "two", java.util.UUID.randomUUID(), 1));
        when(snapshots.ownerAddresses(TENANT)).thenReturn(List.<Object[]>of(new Object[]{"MCP", "two", "a2"}));
        assertThat(store.deciding(TENANT).keptAddress("MCP", "two")).contains("a2");
        verify(snapshots, times(2)).ownerAddresses(TENANT);
    }

    @Test
    @DisplayName("Only approved and stale labels decide; the copy is read once per refresh and again after a change")
    void readOncePerRefresh() {
        when(labels.findByWsTenantNameAndStatusIn(eq(TENANT), anyCollection()))
                .thenReturn(List.of(row("GLOBAL_QUOTE", "APPROVED")));
        LabelStore store = store(60_000);
        assertThat(store.deciding(TENANT).size()).isEqualTo(1);
        assertThat(store.deciding(TENANT).size()).isEqualTo(1);
        verify(labels, times(1)).findByWsTenantNameAndStatusIn(TENANT, List.of("APPROVED", "STALE"));

        store.forget(TENANT);
        store.deciding(TENANT);
        verify(labels, times(2)).findByWsTenantNameAndStatusIn(eq(TENANT), anyCollection());
    }

    @Test
    @DisplayName("A copy read while a change was being made is used once but not kept: the next read sees the change")
    void changeDuringRead() {
        LabelStore store = store(60_000);
        when(labels.findByWsTenantNameAndStatusIn(eq(TENANT), anyCollection())).thenAnswer(inv -> {
            store.forget(TENANT); // a change commits while this read is under way
            return List.of(row("GLOBAL_QUOTE", "APPROVED"));
        });
        store.deciding(TENANT);
        store.deciding(TENANT);
        verify(labels, times(2)).findByWsTenantNameAndStatusIn(eq(TENANT), anyCollection());
    }

    @Test
    @DisplayName("When the labels can't be read again, the last good copy decides; with none, the step can't be "
            + "decided and the failure reaches the caller")
    void readFailure() {
        when(labels.findByWsTenantNameAndStatusIn(eq(TENANT), anyCollection()))
                .thenReturn(List.of(row("GLOBAL_QUOTE", "APPROVED")))
                .thenThrow(new QueryTimeoutException("down"));
        LabelStore store = store(0);
        assertThat(store.deciding(TENANT).size()).isEqualTo(1);
        assertThat(store.deciding(TENANT).size()).as("the copy read before").isEqualTo(1);

        when(labels.findByWsTenantNameAndStatusIn(eq("other.example"), anyCollection()))
                .thenThrow(new QueryTimeoutException("down"));
        assertThatThrownBy(() -> store.deciding("other.example")).isInstanceOf(QueryTimeoutException.class);
    }

    @Test
    @DisplayName("A row that isn't a valid label (unknown effect, kind, status or risk) decides nothing")
    void corruptRows() {
        IntentLabelEntity badEffect = row("A", "APPROVED");
        badEffect.setEffect("EXPLODE");
        IntentLabelEntity badKind = row("B", "APPROVED");
        badKind.setKind("SERVER"); // a server's own row is never labelled; since build order step 85 a prompt is
        IntentLabelEntity badStatus = row("C", "APPROVED");
        badStatus.setStatus("MAYBE");
        IntentLabelEntity badRisk = row("D", "APPROVED");
        badRisk.setRiskTier("EXTREME");
        assertThat(LabelStore.stored(badEffect)).isNull();
        assertThat(LabelStore.stored(badKind)).isNull();
        assertThat(LabelStore.stored(badStatus)).isNull();
        assertThat(LabelStore.stored(badRisk)).isNull();

        when(labels.findByWsTenantNameAndStatusIn(eq(TENANT), anyCollection()))
                .thenReturn(List.of(badEffect, row("GLOBAL_QUOTE", "APPROVED")));
        assertThat(store(5000).deciding(TENANT).all()).extracting(StoredLabel::key).containsExactly("GLOBAL_QUOTE");
    }

    @Test
    @DisplayName("Build order step 85: a prompt's, resource's or address template's row reads back as its label")
    void readOnlyKindsRead() {
        for (String kind : List.of("PROMPT", "RESOURCE", "RESOURCE_TEMPLATE")) {
            IntentLabelEntity e = row("K", "APPROVED");
            e.setKind(kind);
            StoredLabel s = LabelStore.stored(e);
            assertThat(s).as(kind).isNotNull();
            assertThat(s.label().type()).isEqualTo(CapabilityType.valueOf(kind));
        }
        IntentLabelEntity unknown = row("K", "APPROVED");
        unknown.setKind("CARD");
        assertThat(LabelStore.stored(unknown)).isNull();
    }

    @Test
    @DisplayName("A row reads back as the label it holds, with its state, version, risk and approval")
    void storedRow() {
        IntentLabelEntity e = row("GLOBAL_QUOTE", "STALE");
        e.setApprovedBy("admin@acme.example");
        e.setApprovedAt(LocalDateTime.of(2026, 12, 14, 9, 30));
        StoredLabel s = LabelStore.stored(e);
        assertThat(s.status()).isEqualTo(LabelStatus.STALE);
        assertThat(s.status().applies()).isTrue();
        assertThat(s.riskTier()).isEqualTo(LabelRiskTier.NONE);
        assertThat(s.publicName()).isEqualTo("alphavantage_GLOBAL_QUOTE");
        assertThat(s.label()).isEqualTo(new ToolLabel(CapabilityType.TOOL, "alphavantage_GLOBAL_QUOTE",
                ToolEffect.READ, "symbol", false, null, null, null, false, "Reads a quote."));
        assertThat(s.approvedAt()).hasToString("2026-12-14T09:30:00Z");
    }

    @Test
    @DisplayName("Two registrations publishing one name: neither is found by that name, each by its own key")
    void sharedName() {
        IntentLabelEntity one = row("X", "APPROVED");
        one.setPublishedName("shared_name");
        IntentLabelEntity two = row("Y", "APPROVED");
        two.setOwnerName("other");
        two.setPublishedName("shared_name");
        LabelStore.TenantLabels t = new LabelStore.TenantLabels(List.of(LabelStore.stored(one),
                LabelStore.stored(two)), java.util.Map.of(), 1);
        assertThat(t.sharedName(CapabilityType.TOOL, "shared_name")).isTrue();
        assertThat(t.byName(CapabilityType.TOOL, "shared_name")).isEmpty();
        assertThat(t.byKey(CapabilityType.TOOL, "alphavantage", "X")).isNotEmpty();
        assertThat(t.byKey(CapabilityType.TOOL, "other", "Y")).isNotEmpty();
        assertThat(t.byKey(CapabilityType.SKILL, "alphavantage", "X")).as("another kind").isEmpty();
    }

    @Test
    @DisplayName("A change that lost a race to another writer changes nothing and says so; any other failure is "
            + "reported, not swallowed")
    void lostRace() {
        IntentLabelEntity e = row("GLOBAL_QUOTE", "DRAFT");
        when(labels.lockForChange(e.getId(), TENANT)).thenReturn(Optional.of(e));
        LabelStore store = store(5000);

        doThrow(new ObjectOptimisticLockingFailureException(IntentLabelEntity.class, e.getId()))
                .when(labels).saveAndFlush(any());
        assertThat(store.approve(TENANT, e.getId(), 1, "a", LabelStore.ADMIN, "ok", null, null)).isFalse();

        e.setStatus("DRAFT");
        doThrow(new DataIntegrityViolationException("dup",
                new org.hibernate.exception.ConstraintViolationException("dup", new SQLException("dup"),
                        "uk_intent_review_event_seq"))).when(labels).saveAndFlush(any());
        assertThat(store.approve(TENANT, e.getId(), 1, "a", LabelStore.ADMIN, "ok", null, null)).isFalse();

        e.setStatus("DRAFT");
        doThrow(new DataIntegrityViolationException("null",
                new org.hibernate.exception.ConstraintViolationException("null", new SQLException("null"),
                        "intent_label_reason_not_null"))).when(labels).saveAndFlush(any());
        assertThatThrownBy(() -> store.approve(TENANT, e.getId(), 1, "a", LabelStore.ADMIN, "ok", null, null))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    @DisplayName("Only the history's own one-entry-per-number key counts as a lost race")
    void historyNumberTaken() {
        assertThat(LabelStore.historyNumberTaken(new DataIntegrityViolationException("x",
                new org.hibernate.exception.ConstraintViolationException("x", new SQLException(),
                        "UK_INTENT_REVIEW_EVENT_SEQ")))).isTrue();
        assertThat(LabelStore.historyNumberTaken(new DataIntegrityViolationException("x",
                new org.hibernate.exception.ConstraintViolationException("x", new SQLException(),
                        "uk_intent_label_key")))).isFalse();
        assertThat(LabelStore.historyNumberTaken(new DataIntegrityViolationException("uk_intent_review_event_seq")))
                .as("a message alone").isFalse();
        assertThat(LabelStore.historyNumberTaken(null)).isFalse();
    }

    @Test
    @DisplayName("Build order step 83: a label's input roles are kept beside it in one canonical form and read back "
            + "exactly; roles that can't be read make the whole row decide nothing")
    void inputRoles() {
        ToolLabel plain = new ToolLabel(CapabilityType.TOOL, "alphavantage_GLOBAL_QUOTE", ToolEffect.READ, "symbol",
                false, null, null, null, false, "n");
        assertThat(LabelStore.inputRolesJson(plain)).as("no roles: kept as none, so the label reads as reviewed for "
                + "them; build order step 84: no scope values either, written out so the row reads as approved with "
                + "scope values").isEqualTo("{\"inputs\":{},\"scopes\":{}}");
        assertThat(LabelStore.withStoredInputs(plain, "{\"inputs\":{}}").inputs()).isEmpty();
        ToolLabel roles = plain.withInputs(Map.of("entitlement", LabelRole.SCOPE, "datatype", LabelRole.PINNED,
                "symbol", LabelRole.TARGET), Map.of("datatype", "json"));
        String kept = LabelStore.inputRolesJson(roles);
        assertThat(kept).as("the label's own check is never kept twice; names in order")
                .isEqualTo("{\"inputs\":{\"datatype\":\"PINNED\",\"entitlement\":\"SCOPE\"},"
                        + "\"pinned\":{\"datatype\":\"json\"},\"scopes\":{}}");
        assertThat(LabelStore.inputRolesJson(plain.withInputs(Map.of("a", LabelRole.QUERY), Map.of())))
                .isEqualTo("{\"inputs\":{\"a\":\"QUERY\"},\"scopes\":{}}");
        ToolLabel back = LabelStore.withStoredInputs(plain, kept);
        assertThat(back).isEqualTo(roles);
        assertThat(back.inputs()).containsExactlyInAnyOrderEntriesOf(Map.of("datatype", LabelRole.PINNED,
                "entitlement", LabelRole.SCOPE));
        assertThat(back.pinned()).containsExactlyInAnyOrderEntriesOf(Map.of("datatype", "json"));
        assertThat(LabelStore.withStoredInputs(plain, null)).isSameAs(plain);
        assertThat(LabelStore.withStoredInputs(plain, " ")).isSameAs(plain);

        for (String bad : List.of("{bad", "[]", "{}", "{\"inputs\":[]}", "{\"inputs\":{\"a\":\"NOPE\"}}",
                "{\"inputs\":{\"a\":1}}", "{\"inputs\":{\"a\":\"PINNED\"}}",
                "{\"inputs\":{\"a\":\"PINNED\"},\"pinned\":[]}", "{\"inputs\":{\"a\":\"PINNED\"},\"pinned\":{\"a\":2}}",
                "{\"inputs\":{\"a\":\"PINNED\"},\"pinned\":{\"b\":\"x\"}}")) {
            assertThatThrownBy(() -> LabelStore.withStoredInputs(plain, bad)).as(bad)
                    .isInstanceOf(IllegalArgumentException.class);
        }

        IntentLabelEntity good = row("GLOBAL_QUOTE", "APPROVED");
        good.setInputRoles(kept);
        IntentLabelEntity broken = row("TIME_SERIES_DAILY", "APPROVED");
        broken.setInputRoles("{\"inputs\":{\"a\":\"PINNED\"}}");
        when(labels.findByWsTenantNameAndStatusIn(eq(TENANT), anyCollection())).thenReturn(List.of(good, broken));
        LabelStore.TenantLabels deciding = store(5000).deciding(TENANT);
        assertThat(deciding.size()).as("the row whose roles can't be read decides nothing").isEqualTo(1);
        assertThat(LabelStore.stored(good).label().inputs()).containsEntry("datatype", LabelRole.PINNED);
        assertThat(LabelStore.stored(broken)).isNull();
    }

    @Test
    @DisplayName("Build order step 83: a stale label decides while its tool's wording alone changed, or it only gained "
            + "inputs a call may leave out; any other change makes it decide nothing and say the tool changed")
    void staleByChange() {
        for (String kind : List.of("WORDING", "INPUT_ADDED", "CHANGED", "UNCLEAR")) {
            IntentLabelEntity e = row("GLOBAL_QUOTE", "STALE");
            e.setChangeKind(kind);
            e.setChangedParts("description");
            StoredLabel s = LabelStore.stored(e);
            boolean decides = kind.equals("WORDING") || kind.equals("INPUT_ADDED");
            assertThat(s.decides()).as(kind).isEqualTo(decides);
            assertThat(s.changedSinceApproval()).as(kind).isEqualTo(!decides);
            when(labels.findByWsTenantNameAndStatusIn(eq(TENANT), anyCollection())).thenReturn(List.of(e));
            LabelStore.TenantLabels read = store(5000).deciding(TENANT);
            assertThat(read.size()).as(kind).isEqualTo(decides ? 1 : 0);
        }
    }

    @Test
    @DisplayName("A change to a label of another tenant, or at another version, finds nothing to change")
    void notFoundOrMoved() {
        IntentLabelEntity e = row("GLOBAL_QUOTE", "DRAFT");
        when(labels.lockForChange(e.getId(), TENANT)).thenReturn(Optional.of(e));
        LabelStore store = store(5000);
        assertThat(store.approve("other.example", e.getId(), 1, "a", LabelStore.ADMIN, "ok", null, null)).isFalse();
        assertThat(store.approve(TENANT, e.getId(), 2, "a", LabelStore.ADMIN, "ok", null, null)).isFalse();
        verify(labels, never()).saveAndFlush(any());
        verify(events, never()).save(any());
    }

    @Test
    @DisplayName("Build order step 83: a label approved for this version is drafted for its inputs only when it was "
            + "written before inputs had roles and its tool declares an input none of its checks reads")
    void inputsToReview() {
        String def = "{\"name\":\"q\",\"inputSchema\":{\"properties\":{\"symbol\":{\"type\":\"string\"},"
                + "\"datatype\":{\"type\":\"string\"}},\"required\":[\"symbol\"]}}";
        IntentCapabilityDefinitionEntity kept = IntentCapabilityDefinitionEntity.builder().pin("p").definitionText(def)
                .build();
        IntentLabelEntity legacy = row("GLOBAL_QUOTE", "APPROVED");
        assertThat(SetupService.inputsToReview(legacy, kept, "p")).as("written before roles; datatype asks").isTrue();
        IntentLabelEntity none = row("GLOBAL_QUOTE", "APPROVED");
        none.setInputRoles("{\"inputs\":{}}");
        assertThat(SetupService.inputsToReview(none, kept, "p")).as("reviewed, with no roles given").isFalse();
        String onlyTarget = "{\"name\":\"q\",\"inputSchema\":{\"properties\":{\"symbol\":{\"type\":"
                + "\"string\"}}}}";
        assertThat(SetupService.inputsToReview(legacy, IntentCapabilityDefinitionEntity.builder().pin("p")
                .definitionText(onlyTarget).build(), "p")).as("every input is read by a check").isFalse();
        assertThat(SetupService.inputsToReview(legacy, kept, "other")).as("not the version it declares now").isFalse();
        assertThat(SetupService.inputsToReview(legacy, null, "p")).as("its declaration can't be read yet").isFalse();
        IntentLabelEntity broken = row("GLOBAL_QUOTE", "APPROVED");
        broken.setEffect("NOT_AN_EFFECT");
        assertThat(SetupService.inputsToReview(broken, kept, "p")).as("a label that decides nothing").isFalse();
    }

    private static IntentLabelEntity row(String key, String status) {
        LocalDateTime at = LocalDateTime.of(2026, 12, 14, 0, 0);
        return IntentLabelEntity.builder()
                .id(UUID.randomUUID())
                .wsTenantName(TENANT)
                .protocol("MCP")
                .ownerName("alphavantage")
                .kind("TOOL")
                .upstreamKey(key)
                .upstreamKeyS256("s-" + key)
                .publishedName("alphavantage_" + key)
                .version(1)
                .status(status)
                .effect("READ")
                .targetArg("symbol")
                .riskTier("NONE")
                .note("Reads a quote.")
                .pinFormat("mcp.tool/1")
                .pin("p")
                .labelS256("l")
                .source("pack:finance/1")
                .reason("r")
                .createdAt(at)
                .updatedAt(at)
                .statusChangedAt(at)
                .build();
    }

    @Test
    @DisplayName("Build order step 84: a scope input's approved values are kept with its role and read back; a label "
            + "approved before scopes had values keeps any value for its scope inputs")
    void scopeValues() {
        ToolLabel plain = new ToolLabel(CapabilityType.TOOL, "alphavantage_TIME_SERIES_DAILY", ToolEffect.READ,
                "symbol", false, null, null, null, false, "n");
        ToolLabel scoped = plain.withInputs(Map.of("outputsize", LabelRole.SCOPE, "month", LabelRole.SCOPE), Map.of(),
                Map.of("outputsize", ScopeSet.of(List.of("full", "compact")), "month", ScopeSet.ANY));
        String kept = LabelStore.inputRolesJson(scoped);
        assertThat(kept).isEqualTo("{\"inputs\":{\"month\":\"SCOPE\",\"outputsize\":\"SCOPE\"},"
                + "\"scopes\":{\"month\":{\"any\":true},\"outputsize\":{\"values\":[\"compact\",\"full\"]}}}");
        assertThat(LabelStore.withStoredInputs(plain, kept)).isEqualTo(scoped);
        assertThat(LabelStore.withStoredInputs(plain, "{\"inputs\":{\"month\":\"SCOPE\"}}").scopes())
                .as("kept before step 84").containsExactlyEntriesOf(Map.of("month", ScopeSet.ANY));
        assertThat(LabelStore.withStoredInputs(plain, "{\"inputs\":{\"month\":\"SCOPE\"},\"scopes\":{}}").scopes())
                .as("kept since, with none approved").isEmpty();
        for (String bad : List.of("{\"inputs\":{},\"scopes\":[]}", "{\"inputs\":{},\"scopes\":{\"a\":1}}",
                "{\"inputs\":{},\"scopes\":{\"a\":{\"values\":\"x\"}}}")) {
            assertThatThrownBy(() -> LabelStore.withStoredInputs(plain, bad)).as(bad)
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }
}
