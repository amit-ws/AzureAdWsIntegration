package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelDraft.Confidence;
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
    @DisplayName("step 39: a kept draft is written again when drafting now says another effect, risk or certainty, as "
            + "after its agent got a profile or its server was marked trusted; a draft from a setup file stays")
    void sameFollowsTheGatewaysOwnSetup() {
        IntentCapabilitySnapshotEntity kept = IntentCapabilitySnapshotEntity.builder().pin("pin-1").build();
        IntentLabelDraftEntity d = IntentLabelDraftEntity.builder().pin("pin-1").drafterVersion(LabelDrafter.VERSION)
                .referenceSource("pack:finance/2").effect("READ").riskTier("NONE").confidence("MEDIUM").build();
        assertThat(SetupService.same(d, kept, draft(ToolEffect.READ, LabelRiskTier.NONE, Confidence.MEDIUM,
                "pack:finance/2"), null)).isTrue();
        assertThat(SetupService.same(d, kept, draft(ToolEffect.HANDOVER, LabelRiskTier.MEDIUM, Confidence.HIGH,
                "pack:finance/2"), null)).as("its agent got a gateway profile").isFalse();
        assertThat(SetupService.same(d, kept, draft(ToolEffect.READ, LabelRiskTier.NONE, Confidence.HIGH,
                "pack:finance/2"), null)).as("its server was marked trusted").isFalse();
        assertThat(SetupService.same(d, kept, draft(ToolEffect.READ, LabelRiskTier.MEDIUM, Confidence.MEDIUM,
                "pack:finance/2"), null)).isFalse();
        assertThat(SetupService.same(d, kept, draft(ToolEffect.READ, LabelRiskTier.NONE, Confidence.MEDIUM, null),
                null)).isFalse();
        assertThat(SetupService.same(d, IntentCapabilitySnapshotEntity.builder().pin("pin-2").build(),
                draft(ToolEffect.READ, LabelRiskTier.NONE, Confidence.MEDIUM, "pack:finance/2"), null)).isFalse();
        d.setDrafterVersion(LabelDrafter.VERSION - 1);
        assertThat(SetupService.same(d, kept, draft(ToolEffect.READ, LabelRiskTier.NONE, Confidence.MEDIUM,
                "pack:finance/2"), null)).as("drafting changed since").isFalse();
        IntentLabelDraftEntity nothing = IntentLabelDraftEntity.builder().pin("pin-1")
                .drafterVersion(LabelDrafter.VERSION).effect(null).riskTier("HIGH").confidence("LOW").build();
        assertThat(SetupService.same(nothing, kept, draft(null, LabelRiskTier.HIGH, Confidence.LOW, null), null))
                .isTrue();

        IntentLabelDraftEntity imported = IntentLabelDraftEntity.builder().pin("pin-1").drafterVersion(1)
                .referenceSource(SetupService.IMPORT_SOURCE + "file").effect("WRITE").riskTier("LOW")
                .confidence("LOW").build();
        assertThat(SetupService.same(imported, kept, draft(ToolEffect.HANDOVER, LabelRiskTier.MEDIUM, Confidence.HIGH,
                null), null)).as("a file's label stays until it's reviewed").isTrue();

        // Build order step 43: a draft starts with a note; a different note to start from drafts it again, and a draft
        // an admin asked for stays until it's reviewed, like a file's, until the tool changes.
        IntentLabelDraftEntity noted = IntentLabelDraftEntity.builder().pin("pin-1")
                .drafterVersion(LabelDrafter.VERSION).referenceSource("pack:finance/2").effect("READ")
                .riskTier("NONE").confidence("MEDIUM").note("Latest price, by symbol.").build();
        LabelDraft read = draft(ToolEffect.READ, LabelRiskTier.NONE, Confidence.MEDIUM, "pack:finance/2");
        assertThat(SetupService.same(noted, kept, read, "Latest price, by symbol.")).isTrue();
        assertThat(SetupService.same(noted, kept, read, "Another note.")).as("the note to start from changed")
                .isFalse();
        assertThat(SetupService.same(noted, kept, read, null)).isFalse();
        IntentLabelDraftEntity again = IntentLabelDraftEntity.builder().pin("pin-1").drafterVersion(1)
                .why(SetupService.AGAIN).effect("READ").riskTier("NONE").confidence("HIGH").build();
        assertThat(SetupService.same(again, kept, draft(ToolEffect.WRITE, LabelRiskTier.HIGH, Confidence.LOW, null),
                null)).as("drafted again at an admin's request: it stays until it's reviewed").isTrue();
        assertThat(SetupService.same(again, IntentCapabilitySnapshotEntity.builder().pin("pin-2").build(),
                read, null)).as("until the tool changes").isFalse();
    }

    private static LabelDraft draft(ToolEffect effect, LabelRiskTier tier, Confidence confidence, String reference) {
        return new LabelDraft(effect, null, false, null, null, null, false, tier, java.util.Set.of(), confidence,
                List.of(), List.of(), List.of(), reference);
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
