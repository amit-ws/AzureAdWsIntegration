package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalService;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.service.RequestStopService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * An admin ends a person's request or withdraws one waiting card (build order step 13): only a signed-in admin, always
 * in the tenant their sign-in belongs to, with a short reason kept under their name, and never kept by a browser.
 */
class AdminInterventionControllerTest {

    private final RequestStopService stops = mock(RequestStopService.class);
    private final HoldService holds = mock(HoldService.class);
    private final RunStore runs = mock(RunStore.class);
    private final AdminInterventionController controller = new AdminInterventionController(stops, holds, runs);

    private static final UUID RUN = UUID.randomUUID();
    private static final UUID TASK = UUID.randomUUID();
    private static final UUID CARD = UUID.randomUUID();

    private static MockHttpServletRequest admin(String tenant) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "admin-one", tenant));
        return r;
    }

    private static Map<String, Object> why(Object reason) {
        Map<String, Object> body = new HashMap<>();
        body.put("reason", reason);
        return body;
    }

    private static ApprovalService.Reply ended() {
        return new ApprovalService.Reply(200, Map.of("outcome", "ended", "message", "Ended."), null);
    }

    private static IntentRunEntity run(UUID taskId) {
        IntentRunEntity r = new IntentRunEntity();
        r.setId(RUN);
        r.setTaskId(taskId);
        return r;
    }

    @Test
    void signedOutChangesNothing() {
        MockHttpServletRequest anyone = new MockHttpServletRequest();
        for (ResponseEntity<Map<String, Object>> r : List.of(
                controller.endRun(RUN.toString(), why("x"), anyone),
                controller.endCardRequest(CARD.toString(), why("x"), anyone),
                controller.withdraw(CARD.toString(), why("x"), anyone))) {
            assertThat(r.getStatusCode().value()).isEqualTo(401);
            assertThat(r.getBody()).isEqualTo(Map.of("error", AdminInterventionController.NOT_SIGNED_IN));
            assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        }
        verifyNoInteractions(stops, holds, runs);
    }

    @Test
    void everyChangeNeedsAShortReason() {
        for (Map<String, Object> body : new java.util.ArrayList<Map<String, Object>>(java.util.Arrays.asList(
                null, Map.of(), why(null), why(""), why("   "), why(42), why("x".repeat(501))))) {
            for (ResponseEntity<Map<String, Object>> r : List.of(
                    controller.endRun(RUN.toString(), body, admin("acme")),
                    controller.endCardRequest(CARD.toString(), body, admin("acme")),
                    controller.withdraw(CARD.toString(), body, admin("acme")))) {
                assertThat(r.getStatusCode().value()).as(String.valueOf(body)).isEqualTo(400);
                assertThat(r.getBody()).isEqualTo(Map.of("error", AdminInterventionController.NEED_REASON));
            }
        }
        verifyNoInteractions(stops, holds, runs);
    }

    @Test
    void endsARunsRequestInTheAdminsTenant_underTheirName() {
        when(runs.find(RUN, "acme")).thenReturn(Optional.of(run(TASK)));
        when(stops.endForAdmin(eq("acme"), eq(TASK), eq("admin-one"), eq("Wrong account"), any())).thenReturn(ended());

        ResponseEntity<Map<String, Object>> r = controller.endRun(RUN.toString(), why("  Wrong   account "),
                admin("acme"));

        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getBody()).containsEntry("outcome", "ended");
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        verify(stops).endForAdmin(eq("acme"), eq(TASK), eq("admin-one"), eq("Wrong account"), any());
    }

    @Test
    void aRunOfAnotherTenantOrNoRequestIsRefusedInPlainWords() {
        when(runs.find(RUN, "acme")).thenReturn(Optional.empty());
        ResponseEntity<Map<String, Object>> other = controller.endRun(RUN.toString(), why("x"), admin("acme"));
        assertThat(other.getStatusCode().value()).isEqualTo(404);
        assertThat(other.getBody()).isEqualTo(Map.of("error", AdminInterventionController.RUN_NOT_FOUND));

        when(runs.find(RUN, "acme")).thenReturn(Optional.of(run(null)));
        ResponseEntity<Map<String, Object>> none = controller.endRun(RUN.toString(), why("x"), admin("acme"));
        assertThat(none.getStatusCode().value()).isEqualTo(409);
        assertThat(none.getBody()).isEqualTo(Map.of("error", AdminInterventionController.NO_REQUEST));

        for (String bad : new String[]{"not-a-run", "", "1", RUN + "x", "' or 1=1 --"}) {
            ResponseEntity<Map<String, Object>> r = controller.endRun(bad, why("x"), admin("acme"));
            assertThat(r.getStatusCode().value()).as(bad).isEqualTo(404);
        }

        when(runs.find(RUN, "acme")).thenThrow(new IllegalStateException("db down"));
        ResponseEntity<Map<String, Object>> down = controller.endRun(RUN.toString(), why("x"), admin("acme"));
        assertThat(down.getStatusCode().value()).isEqualTo(503);
        assertThat(down.getBody()).isEqualTo(Map.of("error", AdminInterventionController.UNAVAILABLE));
        verifyNoInteractions(stops);
    }

    @Test
    void endsACardsRequest_onlyForAnIntactCardOfTheTenant() {
        when(holds.taskOfCard("acme", CARD)).thenReturn(Optional.of(TASK));
        when(stops.endForAdmin(eq("acme"), eq(TASK), eq("admin-one"), eq("Too risky"), any())).thenReturn(ended());
        assertThat(controller.endCardRequest(CARD.toString(), why("Too risky"), admin("acme")).getStatusCode().value())
                .isEqualTo(200);

        when(holds.taskOfCard("acme", CARD)).thenReturn(Optional.empty());
        ResponseEntity<Map<String, Object>> gone = controller.endCardRequest(CARD.toString(), why("x"), admin("acme"));
        assertThat(gone.getStatusCode().value()).isEqualTo(404);
        assertThat(gone.getBody()).isEqualTo(Map.of("error", AdminInterventionController.CARD_NOT_FOUND));
        assertThat(controller.endCardRequest("nope", why("x"), admin("acme")).getStatusCode().value()).isEqualTo(404);
    }

    @Test
    void storeRepliesPassThrough_withTheirRetryHint() {
        when(runs.find(RUN, "acme")).thenReturn(Optional.of(run(TASK)));
        when(stops.endForAdmin(any(), any(), any(), any(), any())).thenReturn(
                new ApprovalService.Reply(503, Map.of("error", "Press End again.", "tryAgain", true), 2));
        ResponseEntity<Map<String, Object>> r = controller.endRun(RUN.toString(), why("x"), admin("acme"));
        assertThat(r.getStatusCode().value()).isEqualTo(503);
        assertThat(r.getHeaders().getFirst("Retry-After")).isEqualTo("2");
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
    }

    @Test
    void withdrawsOneCard_andSaysWhatHappened() {
        Map<HoldService.AdminWithdrawal, Integer> codes = Map.of(
                HoldService.AdminWithdrawal.WITHDRAWN, 200,
                HoldService.AdminWithdrawal.WITHDRAWN_PLAN, 200,
                HoldService.AdminWithdrawal.NOT_FOUND, 404,
                HoldService.AdminWithdrawal.CHANGED, 409,
                HoldService.AdminWithdrawal.NOT_WAITING, 409,
                HoldService.AdminWithdrawal.FAILED, 503);
        for (HoldService.AdminWithdrawal w : HoldService.AdminWithdrawal.values()) {
            when(holds.withdrawForAdmin(eq("acme"), eq(CARD), eq("admin-one"), eq("Not this one"), any()))
                    .thenReturn(w);
            ResponseEntity<Map<String, Object>> r = controller.withdraw(CARD.toString(), why("Not this one"),
                    admin("acme"));
            assertThat(r.getStatusCode().value()).as(w.name()).isEqualTo(codes.get(w));
            assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
            if (w == HoldService.AdminWithdrawal.WITHDRAWN) {
                assertThat(r.getBody()).containsEntry("outcome", "withdrawn")
                        .containsEntry("message", AdminInterventionController.WITHDRAWN);
            } else if (w == HoldService.AdminWithdrawal.WITHDRAWN_PLAN) {
                assertThat(r.getBody()).as("its request is not one of this tenant's any more")
                        .containsEntry("outcome", "withdrawn")
                        .containsEntry("message", AdminInterventionController.WITHDRAWN_PLAN);
            } else {
                assertThat(r.getBody()).containsOnlyKeys("error");
            }
        }
        ResponseEntity<Map<String, Object>> bad = controller.withdraw("not-a-card", why("x"), admin("acme"));
        assertThat(bad.getStatusCode().value()).isEqualTo(404);
    }

    @Test
    @DisplayName("build order step 114: withdrawing a request's plan ends the request, under the same admin and reason; "
            + "when that can't be done, or it had ended already, the plan is withdrawn all the same")
    void aWithdrawnPlanEndsItsRequest() {
        when(holds.withdrawForAdmin(eq("acme"), eq(CARD), eq("admin-one"), eq("Not this one"), any()))
                .thenReturn(HoldService.AdminWithdrawal.WITHDRAWN_PLAN);
        when(holds.taskOfCard("acme", CARD)).thenReturn(Optional.of(TASK));
        when(stops.endForAdmin(eq("acme"), eq(TASK), eq("admin-one"), eq("Not this one"), any())).thenReturn(ended());
        ResponseEntity<Map<String, Object>> r = controller.withdraw(CARD.toString(), why("Not this one"),
                admin("acme"));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getBody()).isEqualTo(ended().body());
        verify(stops).endForAdmin(eq("acme"), eq(TASK), eq("admin-one"), eq("Not this one"), any());

        for (ApprovalService.Reply other : List.of(
                new ApprovalService.Reply(503, Map.of("error", "Press End again."), 2),
                new ApprovalService.Reply(200, Map.of("outcome", "already-ended", "message", "x"), null))) {
            when(stops.endForAdmin(any(), any(), any(), any(), any())).thenReturn(other);
            assertWithdrawnPlan(controller.withdraw(CARD.toString(), why("Not this one"), admin("acme")));
        }
        when(stops.endForAdmin(any(), any(), any(), any(), any())).thenThrow(new IllegalStateException("db down"));
        assertWithdrawnPlan(controller.withdraw(CARD.toString(), why("Not this one"), admin("acme")));
    }

    private static void assertWithdrawnPlan(ResponseEntity<Map<String, Object>> r) {
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getBody()).isEqualTo(Map.of("outcome", "withdrawn", "message",
                AdminInterventionController.WITHDRAWN_PLAN));
    }

    @Test
    void wordsAreForPeople() {
        for (String w : new String[]{AdminInterventionController.NOT_SIGNED_IN, AdminInterventionController.NEED_REASON,
                AdminInterventionController.RUN_NOT_FOUND, AdminInterventionController.NO_REQUEST,
                AdminInterventionController.CARD_NOT_FOUND, AdminInterventionController.CARD_CHANGED,
                AdminInterventionController.CARD_NOT_WAITING, AdminInterventionController.WITHDRAWN,
                AdminInterventionController.WITHDRAWN_PLAN,
                AdminInterventionController.UNAVAILABLE}) {
            assertThat(w).as(w).doesNotContain("—").doesNotContain("task_id").doesNotContain("hold")
                    .doesNotContain("PDP").doesNotContain("null");
        }
    }
}
