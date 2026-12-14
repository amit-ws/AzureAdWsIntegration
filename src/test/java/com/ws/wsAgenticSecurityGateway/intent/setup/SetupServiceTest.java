package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The drafts rely on one unique key: one open draft per tool or skill per address. Hibernate only logs a warning when
 * it can't create a key, so the drafter checks for it before its first write and refuses to draft without it, saying
 * how to fix it (build order step 36).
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
}
