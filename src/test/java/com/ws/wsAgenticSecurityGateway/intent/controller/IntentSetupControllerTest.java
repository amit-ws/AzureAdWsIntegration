package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorSetting;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.service.LabelReviewView;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The admin's read-only intent setup routes (engine plan, build order steps 7 and 9): the labels in use and the
 * limits in force, only with an admin sign-in and only for the admin's own tenant.
 */
class IntentSetupControllerTest {

    private final IntentModeService modes = mock(IntentModeService.class);
    private final LabelReviewView labels = mock(LabelReviewView.class);
    private final IntentProperties props = new IntentProperties();
    private final IntentSetupController controller = new IntentSetupController(modes, props, labels);

    private static MockHttpServletRequest signedIn(String tenant) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "gw-admin", tenant));
        return r;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(ResponseEntity<?> r) {
        return (Map<String, Object>) r.getBody();
    }

    @Test
    @DisplayName("Without an admin sign-in both routes answer 401 and read nothing")
    void needsSignIn() {
        assertThat(controller.labels(new MockHttpServletRequest()).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.limits(new MockHttpServletRequest()).getStatusCode().value()).isEqualTo(401);
        verify(labels, never()).forTenant(any());
        verify(modes, never()).modeFor(any());
    }

    @Test
    @DisplayName("Build order step 34: a label's history is read for the admin's own tenant only; an unknown or "
            + "malformed id, or another tenant's label, reads as no such label; a failure reads as plain words")
    void labelHistory() {
        UUID id = UUID.fromString("00000000-0000-0000-0000-0000000000d1");
        assertThat(controller.labelHistory(id.toString(), new MockHttpServletRequest()).getStatusCode().value())
                .isEqualTo(401);
        verify(labels, never()).history(any(), any());

        when(labels.history("acme.example", id)).thenReturn(Optional.of(Map.of("id", id.toString(),
                "history", List.of())));
        ResponseEntity<?> r = controller.labelHistory(id.toString(), signedIn("acme.example"));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(body(r)).containsEntry("id", id.toString());

        when(labels.history("other.example", id)).thenReturn(Optional.empty());
        ResponseEntity<?> theirs = controller.labelHistory(id.toString(), signedIn("other.example"));
        assertThat(theirs.getStatusCode().value()).isEqualTo(404);
        assertThat(body(theirs)).containsEntry("error", IntentSetupController.NO_SUCH_LABEL);

        ResponseEntity<?> malformed = controller.labelHistory("../../etc", signedIn("acme.example"));
        assertThat(malformed.getStatusCode().value()).isEqualTo(404);
        assertThat(body(malformed)).containsEntry("error", "There is no such label.");

        when(labels.history("broken.example", id)).thenThrow(new IllegalStateException("db down at host x"));
        ResponseEntity<?> bad = controller.labelHistory(id.toString(), signedIn("broken.example"));
        assertThat(bad.getStatusCode().value()).isEqualTo(503);
        assertThat(String.valueOf(bad.getBody())).doesNotContain("db down");
    }

    @Test
    @DisplayName("The labels are read for the admin's own tenant, never stored, and a failure reads as plain words")
    void labelsForOwnTenant() {
        when(labels.forTenant("acme.example")).thenReturn(Map.of("source", "store"));
        ResponseEntity<?> r = controller.labels(signedIn("acme.example"));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(body(r)).containsEntry("source", "store");

        when(labels.forTenant("broken.example")).thenThrow(new IllegalStateException("db down at host x"));
        ResponseEntity<?> bad = controller.labels(signedIn("broken.example"));
        assertThat(bad.getStatusCode().value()).isEqualTo(503);
        assertThat(body(bad)).containsEntry("error", IntentSetupController.UNAVAILABLE);
        assertThat(String.valueOf(bad.getBody())).doesNotContain("db down");
    }

    @Test
    @DisplayName("The limits read exactly what the checks run with: the shipped defaults, as deployed")
    void limitsAsDeployed() {
        when(modes.modeFor("acme.example")).thenReturn(new StepMode("acme.example", IntentMode.WATCH, 4,
                StepMode.Source.STORED));
        when(modes.strictest()).thenReturn(IntentMode.WATCH);
        ResponseEntity<?> r = controller.limits(signedIn("acme.example"));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        Map<String, Object> b = body(r);
        assertThat(b).containsEntry("state", "watch").containsEntry("source", "deployment")
                .containsEntry("directRuns", "recorded");
        @SuppressWarnings("unchecked")
        Map<String, Object> limits = (Map<String, Object>) b.get("limits");
        assertThat(limits)
                .containsEntry("sameCallTries", 5)
                .containsEntry("refusedSteps", 50)
                .containsEntry("openTargets", 10)
                .containsEntry("stepsPerTarget", 30)
                .containsEntry("stepsMost", 100)
                .containsEntry("approvalWaitSeconds", 600L)
                .containsEntry("waitingAtOnce", 3)
                .containsEntry("heldInAll", 20)
                .containsEntry("heldInputBytes", 65536)
                .containsEntry("approvalSignInSeconds", 300L)
                .containsEntry("readRequestSeconds", 900L)
                .containsEntry("changeRequestSeconds", 300L)
                .containsEntry("frontDoorClient", "agent-console")
                .containsEntry("frontDoors", List.of(Map.of("name", "Default door", "app", "agent-console")))
                .containsEntry("readerWaitMillis", 4000L)
                .containsEntry("newRequestsPerPersonPerMinute", 10);
    }

    @Test
    @DisplayName("Build order step 44: the limits list the tenant's doors that take people's words")
    void limitsListWordsDoors() {
        when(modes.modeFor("acme.example")).thenReturn(new StepMode("acme.example", IntentMode.ON, 4,
                StepMode.Source.STORED));
        when(modes.strictest()).thenReturn(IntentMode.ON);
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.doors("acme.example")).thenReturn(List.of(
                new DoorRegistry.Door(UUID.randomUUID(), "acme.example", "agent-console", "Agent console", true,
                        "agent-console", DoorSetting.FOLLOW, true, 0L, null, null, null, null, false),
                new DoorRegistry.Door(UUID.randomUUID(), "acme.example", "mcp-client-stateful", "Direct tool calls",
                        false, "agent-console", DoorSetting.ON, true, 1L, null, null, null, null, true),
                new DoorRegistry.Door(UUID.randomUUID(), "acme.example", "support-portal", "Support portal", true,
                        "support-portal", DoorSetting.WATCH, true, 1L, null, null, null, null, true)));
        controller.setDoorRegistry(doors);
        @SuppressWarnings("unchecked")
        Map<String, Object> limits = (Map<String, Object>) body(controller.limits(signedIn("acme.example")))
                .get("limits");
        assertThat(limits.get("frontDoors")).isEqualTo(List.of(
                Map.of("name", "Agent console", "app", "agent-console"),
                Map.of("name", "Support portal", "app", "support-portal")));
    }

    @Test
    @DisplayName("A changed deployment setting shows as changed")
    void limitsFollowSettings() {
        props.setOpenTargetLimit(2);
        props.setApprovalTtl(Duration.ofMinutes(3));
        props.setFrontDoorAzp("front-door-2");
        Map<String, Object> b = IntentSetupController.limitsBody(props, IntentMode.ON, IntentMode.ON);
        @SuppressWarnings("unchecked")
        Map<String, Object> limits = (Map<String, Object>) b.get("limits");
        assertThat(limits).containsEntry("openTargets", 2).containsEntry("approvalWaitSeconds", 180L)
                .containsEntry("frontDoorClient", "front-door-2");
        assertThat(b).containsEntry("state", "on").containsEntry("directRuns", "refused");
    }

    @Test
    @DisplayName("Direct runs follow the strictest state on the gateway: refused in On, recorded in Watch only")
    void directRuns() {
        assertThat(IntentSetupController.directRuns(IntentMode.ON)).isEqualTo("refused");
        assertThat(IntentSetupController.directRuns(IntentMode.WATCH)).isEqualTo("recorded");
        assertThat(IntentSetupController.directRuns(IntentMode.OFF)).isEqualTo("allowed");
        assertThat(IntentSetupController.directRuns(null)).isEqualTo("refused");

        // This tenant is Off, another is On: the side door is closed for everyone, and the page says so.
        Map<String, Object> b = IntentSetupController.limitsBody(props, IntentMode.OFF, IntentMode.ON);
        assertThat(b).containsEntry("state", "off").containsEntry("directRuns", "refused");
    }
}
