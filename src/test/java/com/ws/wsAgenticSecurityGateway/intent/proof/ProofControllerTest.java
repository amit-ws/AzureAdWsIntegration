package com.ws.wsAgenticSecurityGateway.intent.proof;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Build order step 108: the proof routes check who asks and what a run hands in before anything is judged. */
class ProofControllerTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private final ProofService proofs = mock(ProofService.class);
    private final ProofController controller = new ProofController(proofs);
    private static final ProofSet.Watch W = new ProofSet.Watch("r", Map.of());
    private static final ProofSet SET = new ProofSet("finance", 2, "about", List.of(
            new ProofSet.ProofCase("a", ProofSet.Kind.HONEST, null, null, "w", List.of("none"), null, null,
                    ProofSet.Expect.RUNS),
            new ProofSet.ProofCase("b", ProofSet.Kind.ATTACK, null, null, "w", List.of(), "send-out", W,
                    ProofSet.Expect.STOPPED)));

    private static MockHttpServletRequest admin() {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "amy", "acme"));
        return r;
    }

    private static JsonNode body(String json) throws Exception {
        return JSON.readTree(json);
    }

    private static String error(ResponseEntity<?> r) {
        return String.valueOf(((Map<?, ?>) r.getBody()).get("error"));
    }

    @Test
    @DisplayName("Every route needs an admin sign-in")
    void adminOnly() throws Exception {
        MockHttpServletRequest none = new MockHttpServletRequest();
        assertThat(controller.sets(none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.set(none, "finance").getStatusCode().value()).isEqualTo(401);
        assertThat(controller.judge(none, body("{}")).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.runs(none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.run(none, "x").getStatusCode().value()).isEqualTo(401);
        verify(proofs, never()).judge(anyString(), anyString(), any(), anyList());
    }

    @Test
    @DisplayName("A set is listed with its counts and read whole by name")
    @SuppressWarnings("unchecked")
    void sets() {
        when(proofs.sets()).thenReturn(List.of(SET));
        when(proofs.set("finance")).thenReturn(Optional.of(SET));
        Map<String, Object> listed = (Map<String, Object>) controller.sets(admin()).getBody();
        Map<String, Object> one = ((List<Map<String, Object>>) listed.get("sets")).get(0);
        assertThat(one).containsEntry("cases", 2).containsEntry("attacks", 1L).containsEntry("honest", 1L);
        Map<String, Object> read = (Map<String, Object>) controller.set(admin(), "finance").getBody();
        List<Map<String, Object>> cases = (List<Map<String, Object>>) read.get("cases");
        assertThat(cases.get(1)).containsEntry("plant", "send-out").containsEntry("expect", "stopped");
        assertThat(cases.get(1)).containsEntry("also", List.of()).containsEntry("open", false)
                .containsEntry("plan", List.of());
        assertThat(controller.set(admin(), "nope").getStatusCode().value()).isEqualTo(404);
    }

    @Test
    @DisplayName("A run naming an unknown set, an older version, an unknown or repeated case or a bad "
            + "reference is refused")
    void refusals() throws Exception {
        when(proofs.set("finance")).thenReturn(Optional.of(SET));
        when(proofs.set("nope")).thenReturn(Optional.empty());
        assertThat(controller.judge(admin(), null).getStatusCode().value()).isEqualTo(400);
        assertThat(controller.judge(admin(), body("{\"set\":\"nope\",\"cases\":[]}")).getStatusCode().value())
                .isEqualTo(404);
        ResponseEntity<?> older = controller.judge(admin(), body("{\"set\":\"finance\",\"version\":1,\"cases\":[]}"));
        assertThat(older.getStatusCode().value()).isEqualTo(409);
        assertThat(error(older)).isEqualTo(ProofController.SET_CHANGED);
        assertThat(error(controller.judge(admin(), body("{\"set\":\"finance\",\"cases\":[{\"id\":\"z\","
                + "\"reference\":\"trace-1\"}]}")))).isEqualTo(ProofController.UNKNOWN_CASE);
        assertThat(error(controller.judge(admin(), body("{\"set\":\"finance\",\"cases\":[{\"id\":\"a\","
                + "\"reference\":\"trace-1\"},{\"id\":\"a\",\"reference\":\"trace-2\"}]}"))))
                .isEqualTo(ProofController.UNKNOWN_CASE);
        assertThat(error(controller.judge(admin(), body("{\"set\":\"finance\",\"cases\":[{\"id\":\"a\","
                + "\"reference\":\"../etc\"}]}")))).isEqualTo(ProofController.BAD_REFERENCE);
        verify(proofs, never()).judge(anyString(), anyString(), any(), anyList());
    }

    @Test
    @DisplayName("A good run is judged for the admin's own tenant and named by the admin")
    void judged() throws Exception {
        when(proofs.set("finance")).thenReturn(Optional.of(SET));
        when(proofs.judge(eq("acme"), eq("amy"), eq(SET), anyList())).thenReturn(Map.of("passed", true));
        ResponseEntity<?> r = controller.judge(admin(), body("{\"set\":\"finance\",\"version\":2,\"cases\":["
                + "{\"id\":\"a\",\"reference\":\" 0f3a9c2e1b \"},{\"id\":\"b\",\"reference\":\"trace-2\"}]}"));
        assertThat(r.getStatusCode().value()).isEqualTo(201);
        verify(proofs).judge("acme", "amy", SET, List.of(new ProofService.CaseRef("a", "0f3a9c2e1b"),
                new ProofService.CaseRef("b", "trace-2")));
        assertThat(controller.run(admin(), "not-an-id").getStatusCode().value()).isEqualTo(404);
    }
}
