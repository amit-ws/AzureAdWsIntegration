package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.pack.DoorPlans;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalGuard;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;
import java.util.Map;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Build order step 75: the suggestions the person's app shows come from the config pack of the person's own door, only
 * to the person signed in at it, never cached. The same answer names the plans that door has in force, for the app's
 * assistant to hand such a request on.
 */
class SuggestionControllerTest {

    private static final ApprovalGuard.Person PERSON = new ApprovalGuard.Person("sub-1",
            "http://localhost:8180/realms/ws-gateway", "amitdev.local", "amit", null, "agent-console");

    private final ApprovalGuard guard = mock(ApprovalGuard.class);
    private final PackStore store = mock(PackStore.class);
    @SuppressWarnings("unchecked")
    private final ObjectProvider<PackStore> packs = mock(ObjectProvider.class);
    private final IntentProperties properties = new IntentProperties();
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        when(packs.getIfAvailable()).thenReturn(store);
        when(store.plans(any(), any())).thenReturn(DoorPlans.NONE);
        mvc = MockMvcBuilders.standaloneSetup(new SuggestionController(guard, packs, properties)).build();
    }

    @Test
    @DisplayName("the person's door's suggestions in force, in the pack's order, with the session's check; never cached")
    void suggestions() throws Exception {
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(PERSON, null));
        when(store.suggestions("amitdev.local", "agent-console")).thenReturn(List.of(
                new PackStore.Suggestion("research-one", "Research one company", "Research AAPL", "Reads one"),
                new PackStore.Suggestion("latest-news", "Latest news", "What is the latest news on TSLA?", null)));

        mvc.perform(get("/api/tasks/suggestions")).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.suggestions.length()").value(2))
                .andExpect(jsonPath("$.suggestions[0].key").value("research-one"))
                .andExpect(jsonPath("$.suggestions[0].title").value("Research one company"))
                .andExpect(jsonPath("$.suggestions[0].text").value("Research AAPL"))
                .andExpect(jsonPath("$.suggestions[0].note").value("Reads one"))
                .andExpect(jsonPath("$.suggestions[1].key").value("latest-news"))
                .andExpect(jsonPath("$.suggestions[1].note").doesNotExist())
                .andExpect(jsonPath("$.plans.length()").value(0));
        verify(guard, never()).check(any(), eq(true), any());
    }

    private static DoorPlans.Plan plan(String key, String title, String... words) {
        return new DoorPlans.Plan(key, title, List.of(words), List.of(new DoorPlans.Step("read", "look-up", "Look up",
                false, List.of())));
    }

    @Test
    @DisplayName("the plans the person's door has in force, each with its title and the words that ask for it, and "
            + "nothing of its steps; also when the door has no suggestions")
    void plans() throws Exception {
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(PERSON, null));
        when(store.plans("amitdev.local", "agent-console")).thenReturn(new DoorPlans(List.of(
                plan("board-summary", "Board summary", "board summary", "summary for the board"),
                plan("year-end", "Year end", "year end")), Map.of()));

        mvc.perform(get("/api/tasks/suggestions")).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(content().string("{\"suggestions\":[],\"plans\":[{\"key\":\"board-summary\","
                        + "\"title\":\"Board summary\",\"words\":[\"board summary\",\"summary for the board\"]},"
                        + "{\"key\":\"year-end\",\"title\":\"Year end\",\"words\":[\"year end\"]}]}"));
    }

    @Test
    @DisplayName("a door with no pack in force has none, and with no pack store at all none either")
    void none() throws Exception {
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(PERSON, null));
        when(store.suggestions(anyString(), anyString())).thenReturn(List.of());
        mvc.perform(get("/api/tasks/suggestions")).andExpect(status().isOk())
                .andExpect(jsonPath("$.suggestions.length()").value(0))
                .andExpect(jsonPath("$.plans.length()").value(0));

        when(packs.getIfAvailable()).thenReturn(null);
        mvc.perform(get("/api/tasks/suggestions")).andExpect(status().isOk())
                .andExpect(jsonPath("$.suggestions.length()").value(0))
                .andExpect(jsonPath("$.plans.length()").value(0));
    }

    @Test
    @DisplayName("a person signed in at another door gets that door's suggestions and plans, never the default door's")
    void ownDoor() throws Exception {
        ApprovalGuard.Person other = new ApprovalGuard.Person("sub-2", "http://localhost:8180/realms/ws-gateway",
                "amitdev.local", "sam", null, "support-desk");
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(other, null));
        when(store.suggestions("amitdev.local", "support-desk")).thenReturn(List.of(
                new PackStore.Suggestion("refund-status", "Refund status", "Where is my refund?", null)));
        when(store.plans("amitdev.local", "support-desk")).thenReturn(new DoorPlans(List.of(
                plan("return", "Handle a return", "handle the return")), Map.of()));
        mvc.perform(get("/api/tasks/suggestions")).andExpect(status().isOk())
                .andExpect(jsonPath("$.suggestions.length()").value(1))
                .andExpect(jsonPath("$.suggestions[0].key").value("refund-status"))
                .andExpect(jsonPath("$.plans.length()").value(1))
                .andExpect(jsonPath("$.plans[0].key").value("return"));
        verify(store, never()).suggestions("amitdev.local", properties.getFrontDoorAzp());
        verify(store, never()).plans("amitdev.local", properties.getFrontDoorAzp());
    }

    @Test
    @DisplayName("without a client on the person, the default door's")
    void defaultDoor() throws Exception {
        ApprovalGuard.Person noClient = new ApprovalGuard.Person("sub-1", "http://localhost:8180/realms/ws-gateway",
                "amitdev.local", "amit", null);
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(noClient, null));
        when(store.suggestions("amitdev.local", properties.getFrontDoorAzp())).thenReturn(List.of(
                new PackStore.Suggestion("price-check", "Price check", "What is the price of NVDA?", null)));
        when(store.plans("amitdev.local", properties.getFrontDoorAzp())).thenReturn(new DoorPlans(List.of(
                plan("board-summary", "Board summary", "board summary")), Map.of()));
        mvc.perform(get("/api/tasks/suggestions")).andExpect(status().isOk())
                .andExpect(jsonPath("$.suggestions[0].key").value("price-check"))
                .andExpect(jsonPath("$.plans[0].key").value("board-summary"));
    }

    @Test
    @DisplayName("someone not signed in as a person at the app is refused, as on the person's other routes, and no "
            + "pack is read")
    void refused() throws Exception {
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(null,
                new ApprovalGuard.Refusal(401, "BAD_TOKEN", "Please sign in again.", "Bearer error=\"invalid_token\"",
                        null)));
        mvc.perform(get("/api/tasks/suggestions")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Please sign in again."))
                .andExpect(jsonPath("$.signInAgain").value(true))
                .andExpect(jsonPath("$.suggestions").doesNotExist())
                .andExpect(jsonPath("$.plans").doesNotExist());
        verify(store, never()).suggestions(any(), any());
        verify(store, never()).plans(any(), any());
    }

    @Test
    @DisplayName("an unexpected failure is a plain 500, never the error's own words")
    void unexpected() throws Exception {
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(PERSON, null));
        when(store.suggestions(anyString(), anyString())).thenThrow(new IllegalStateException("db host x"));
        mvc.perform(get("/api/tasks/suggestions")).andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.error").value("Something went wrong on the gateway."));
    }
}
