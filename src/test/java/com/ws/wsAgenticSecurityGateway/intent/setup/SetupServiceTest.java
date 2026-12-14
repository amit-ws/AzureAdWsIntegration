package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The drafts rely on one unique key: one open draft per tool or skill per address. Hibernate only logs a warning when
 * it can't create a key, so the drafter checks for it before its first write and refuses to draft without it, saying
 * how to fix it (build order step 36). And a draft an admin reviewed while the drafter ran stays reviewed (step 37).
 */
class SetupServiceTest {

    @Test
    @DisplayName("without its one open draft key the drafter reads and writes nothing, and says how to fix it")
    void refusesWithoutTheKey() {
        IntentCapabilitySnapshotRepository snapshots = mock(IntentCapabilitySnapshotRepository.class);
        IntentCapabilityDefinitionRepository definitions = mock(IntentCapabilityDefinitionRepository.class);
        IntentLabelDraftRepository drafts = mock(IntentLabelDraftRepository.class);
        LabelStore labels = mock(LabelStore.class);
        when(drafts.countDraftKeys()).thenReturn(0L);
        SetupService setup = new SetupService(snapshots, definitions, drafts, labels, null, null);

        assertThatThrownBy(() -> setup.reconcile("t1", null, null, Instant.now()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("uk_intent_label_draft_open")
                .hasMessageContaining("Recreate the intent_label_draft table");
        verifyNoInteractions(snapshots, definitions, labels);
        verify(drafts, never()).saveAndFlush(any());
    }

    @Test
    @DisplayName("a key on the wrong columns counts as missing")
    void refusesAWrongKey() {
        IntentLabelDraftRepository drafts = mock(IntentLabelDraftRepository.class);
        when(drafts.countDraftKeys()).thenReturn(2L);
        SetupService setup = new SetupService(mock(IntentCapabilitySnapshotRepository.class),
                mock(IntentCapabilityDefinitionRepository.class), drafts, mock(LabelStore.class), null, null);
        assertThatThrownBy(setup::checkKeys).isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("a draft an admin approved or rejected while the drafter ran isn't drafted again over their review")
    void leavesADraftAnAdminClosedWhileItRan() {
        IntentCapabilitySnapshotRepository snapshots = mock(IntentCapabilitySnapshotRepository.class);
        IntentCapabilityDefinitionRepository definitions = mock(IntentCapabilityDefinitionRepository.class);
        IntentLabelDraftRepository drafts = mock(IntentLabelDraftRepository.class);
        LabelStore labels = mock(LabelStore.class);
        when(drafts.countDraftKeys()).thenReturn(1L);
        String pin = "P".repeat(43);
        String key = "K".repeat(43);
        UUID snap = UUID.randomUUID();
        IntentCapabilitySnapshotEntity s = IntentCapabilitySnapshotEntity.builder().id(snap).wsTenantName("t1")
                .protocol("MCP").ownerName("ops").kind("TOOL").upstreamKey("lookup").upstreamKeyS256(key)
                .publishedName("ops_lookup").pinFormat("mcp.tool/1").pin(pin).status("ACTIVE").endpointS256("e-ops")
                .build();
        when(snapshots.findByWsTenantNameAndKindInAndStatus(eq("t1"), any(), eq("ACTIVE"))).thenReturn(List.of(s));
        when(definitions.findCurrentForOwner("t1", "MCP", "ops")).thenReturn(List.of(
                IntentCapabilityDefinitionEntity.builder().snapshotId(snap).pin(pin).pinFormat("mcp.tool/1")
                        .definitionText("{\"name\":\"lookup\",\"description\":\"Returns the latest price for a "
                                + "symbol.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"symbol\":"
                                + "{\"type\":\"string\"}},\"required\":[\"symbol\"]}}").build()));
        // An open draft by an older drafter: this run writes it again, unless it was closed in between.
        IntentLabelDraftEntity open = IntentLabelDraftEntity.builder().id(UUID.randomUUID()).wsTenantName("t1")
                .protocol("MCP").ownerName("ops").kind("TOOL").upstreamKey("lookup").upstreamKeyS256(key)
                .endpointS256("e-ops").snapshotId(snap).pinFormat("mcp.tool/1").pin(pin).why("NEW")
                .drafterVersion(LabelDrafter.VERSION - 1).status(IntentLabelDraftEntity.OPEN).openSlot(1)
                .riskTier("NONE").confidence("LOW").rolesJson("[]").evidenceJson("[]").questionsJson("[]").build();
        when(drafts.findByWsTenantNameAndStatus("t1", IntentLabelDraftEntity.OPEN)).thenReturn(List.of(open));
        IntentLabelDraftEntity rejected = IntentLabelDraftEntity.builder().id(open.getId()).wsTenantName("t1")
                .status(IntentLabelDraftEntity.CLOSED).closedWhy(SetupService.REJECTED).build();
        when(drafts.lockForReview(open.getId(), "t1")).thenReturn(Optional.of(rejected));
        SetupService setup = new SetupService(snapshots, definitions, drafts, labels,
                new LabelDrafter(Lexicon.english(), List.of(LabelPack.load(LabelPack.FINANCE))), null);

        SetupService.Result r = setup.reconcile("t1", null, null, Instant.now());
        assertThat(r.drafted()).isZero();
        verify(drafts, never()).saveAndFlush(any());

        // Still open when locked: the older draft closes and the new one is written.
        when(drafts.lockForReview(open.getId(), "t1")).thenReturn(Optional.of(open));
        assertThat(setup.reconcile("t1", null, null, Instant.now()).drafted()).isEqualTo(1);
        verify(drafts, times(2)).saveAndFlush(any());
        assertThat(open.getClosedWhy()).isEqualTo(SetupService.REDRAFTED);
    }
}
