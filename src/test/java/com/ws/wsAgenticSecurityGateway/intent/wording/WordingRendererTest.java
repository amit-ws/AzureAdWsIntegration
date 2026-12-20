package com.ws.wsAgenticSecurityGateway.intent.wording;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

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
        DoorRegistry doors = mock(DoorRegistry.class); // doors with no name: the words as the pack gives them
        WordingRenderer r = new WordingRenderer(packs, props, doors);
        assertThat(r.forApp(TENANT, null)).isSameAs(FINANCE);
        assertThat(r.forApp(TENANT, "")).isSameAs(FINANCE);
        assertThat(r.forApp(TENANT, "helpdesk-app")).isSameAs(Wording.NEUTRAL);
        assertThat(r.forDoor(TENANT, null)).as("a door's own words need the door").isSameAs(Wording.NEUTRAL);

        IntentProperties noFrontDoor = new IntentProperties();
        noFrontDoor.setFrontDoorAzp(null);
        PackStore unused = mock(PackStore.class);
        assertThat(new WordingRenderer(unused, noFrontDoor, doors).forApp(TENANT, null)).isSameAs(Wording.NEUTRAL);
        verify(unused, never()).wording(any(), any());
    }

    @Test
    @DisplayName("a door's sentences name the door by its display name, else 'the app', never 'the console' (step 53)")
    void doorNamed() {
        PackStore packs = mock(PackStore.class);
        when(packs.wording(TENANT, "agent-console")).thenReturn(FINANCE);
        when(packs.wording(TENANT, "helpdesk-app")).thenReturn(Wording.NEUTRAL);
        when(packs.wording(TENANT, "other-app")).thenReturn(Wording.NEUTRAL);
        IntentProperties props = new IntentProperties();
        props.setFrontDoorAzp("agent-console");
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.nameOf(TENANT, "agent-console")).thenReturn(Optional.of("Agent console"));
        when(doors.nameOf(TENANT, "helpdesk-app")).thenReturn(Optional.of("Support desk"));
        when(doors.nameOf(TENANT, "other-app")).thenThrow(new IllegalStateException("connection refused"));
        WordingRenderer r = new WordingRenderer(packs, props, doors);

        Wording console = r.forApp(TENANT, null);
        assertThat(console.door()).isEqualTo("Agent console");
        assertThat(console.reason(ReasonCode.WORDS_PASSED_ON).text())
                .isEqualTo("your words were passed on by something other than Agent console");
        assertThat(console.reason(ReasonCode.MORE_CALLS_NEEDED).text()).as("the pack's own words are kept")
                .isEqualTo("this request needs more lookups");
        assertThat(r.forDoor(TENANT, "helpdesk-app").reason(ReasonCode.NO_TASK).text())
                .isEqualTo("this step isn't part of a request from Support desk");
        assertThat(r.forDoor(TENANT, "other-app").reason(ReasonCode.WORDS_WRONG_PLACE).text())
                .as("a name that can't be read").isEqualTo("the person's words came from somewhere other than the app");
        assertThat(Wording.NEUTRAL.reason(ReasonCode.WORDS_PASSED_ON).text())
                .isEqualTo("your words were passed on by something other than the app");
        for (ReasonCode c : ReasonCode.values()) {
            assertThat(c.text()).as(c.name()).doesNotContainIgnoringCase("console");
            assertThat(console.reason(c, java.util.Map.of("tool", "t", "kinds", "k", "count", 3, "ticker", "X",
                    "company", "X", "side", "buy")).text()).as(c.name()).doesNotContain("{door}");
        }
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
