package com.ws.wsAgenticSecurityGateway.intent.wording;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The one source of the words people read (build order step 52): a door's words come from that door's config pack, a
 * door without wording of its own reads the neutral defaults, and reading never fails a step.
 */
class WordingRendererTest {

    private static final String TENANT = "acme";
    private static final Wording FINANCE = FinanceWording.get();

    @Test
    @DisplayName("each door reads its own pack's words; a door with none, and no door, read the neutral defaults")
    void wordsByDoor() {
        List<String> asked = new ArrayList<>();
        WordingRenderer r = new WordingRenderer((tenant, door) -> {
            asked.add(tenant + "/" + door);
            return "agent-console".equals(door) ? FINANCE : null;
        });
        assertThat(r.forDoor(TENANT, "agent-console")).isSameAs(FINANCE);
        assertThat(r.forDoor(TENANT, "helpdesk-app")).isSameAs(Wording.NEUTRAL);
        assertThat(r.forDoor(TENANT, null)).isSameAs(Wording.NEUTRAL);
        assertThat(r.forDoor(TENANT, " ")).isSameAs(Wording.NEUTRAL);
        assertThat(asked).as("no door is never looked up").containsExactly("acme/agent-console", "acme/helpdesk-app");
        assertThat(r.forDoor(TENANT, "agent-console").reason(ReasonCode.MORE_CALLS_NEEDED).text())
                .isEqualTo("this request needs more lookups");
        assertThat(r.forDoor(TENANT, "helpdesk-app").reason(ReasonCode.MORE_CALLS_NEEDED).text())
                .isEqualTo("this request needs more steps");
    }

    @Test
    @DisplayName("reading never fails a step: a pack that can't be read gives the neutral words")
    void neverThrows() {
        WordingRenderer r = new WordingRenderer((tenant, door) -> {
            throw new IllegalStateException("connection refused");
        });
        for (int i = 0; i < 3; i++) {
            assertThat(r.forDoor(TENANT, "agent-console")).isSameAs(Wording.NEUTRAL);
            assertThat(r.forApp(TENANT, "agent-console")).isSameAs(Wording.NEUTRAL);
        }
        assertThat(WordingRenderer.NEUTRAL.forDoor(TENANT, "agent-console")).isSameAs(Wording.NEUTRAL);
        assertThat(WordingRenderer.NEUTRAL.forApp(null, null)).isSameAs(Wording.NEUTRAL);
    }

    @Test
    @DisplayName("a person's screens word by the app they signed in to, or the front door's when the sign-in names none")
    void forApp() {
        PackStore packs = mock(PackStore.class);
        when(packs.wording(TENANT, "agent-console")).thenReturn(FINANCE);
        when(packs.wording(TENANT, "helpdesk-app")).thenReturn(Wording.NEUTRAL);
        IntentProperties props = new IntentProperties();
        props.setFrontDoorAzp("agent-console");
        WordingRenderer r = new WordingRenderer(packs, props);
        assertThat(r.forApp(TENANT, null)).isSameAs(FINANCE);
        assertThat(r.forApp(TENANT, "")).isSameAs(FINANCE);
        assertThat(r.forApp(TENANT, "helpdesk-app")).isSameAs(Wording.NEUTRAL);
        assertThat(r.forDoor(TENANT, null)).as("a door's own words need the door").isSameAs(Wording.NEUTRAL);

        IntentProperties noFrontDoor = new IntentProperties();
        noFrontDoor.setFrontDoorAzp(null);
        PackStore unused = mock(PackStore.class);
        assertThat(new WordingRenderer(unused, noFrontDoor).forApp(TENANT, null)).isSameAs(Wording.NEUTRAL);
        verify(unused, never()).wording(any(), any());
    }

    @Test
    @DisplayName("words for every door (tests that word everything as one business does) reach no door too")
    void always() {
        WordingRenderer r = WordingRenderer.always(FINANCE);
        assertThat(r.forDoor(TENANT, null)).isSameAs(FINANCE);
        assertThat(r.forDoor(null, "anything")).isSameAs(FINANCE);
        assertThat(r.forApp(TENANT, null)).isSameAs(FINANCE);
        assertThat(FinanceWording.renderer().forDoor(TENANT, "x").text(WordingKey.CARD_MORE_CALLS))
                .isEqualTo(FINANCE.text(WordingKey.CARD_MORE_CALLS));
    }

    @Test
    @DisplayName("the finance pack words every text the gateway has, in its own words, and nothing else")
    void financeWordsEverything() {
        var items = FinanceWording.items();
        assertThat(items.keySet()).containsExactlyInAnyOrderElementsOf(WordingKey.byKey().keySet());
        for (WordingKey k : WordingKey.values()) {
            assertThat(FINANCE.has(k)).as(k.key()).isTrue();
        }
    }
}
