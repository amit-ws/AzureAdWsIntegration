package com.ws.wsAgenticSecurityGateway.intent.door;

import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.mode.ModeView;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunRepository;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The tenant's doors for a gateway admin (build order step 44): only with an admin sign-in, only the admin's own
 * tenant; a change names the version it was read at and is refused without one (428) or from an old one (412); every
 * refusal reads as plain words; the list shows the state each door's steps run in now and where it comes from.
 */
class IntentDoorControllerTest {

    private static final String TENANT = "acme.example";
    private static final UUID CONSOLE_ID = UUID.fromString("00000000-0000-0000-0000-0000000000c1");
    private static final UUID DIRECT_ID = UUID.fromString("00000000-0000-0000-0000-0000000000d1");

    private final DoorRegistry doors = mock(DoorRegistry.class);
    private final IntentModeService modes = mock(IntentModeService.class);
    private final IntentRunRepository runs = mock(IntentRunRepository.class);
    private final IntentDoorController controller = new IntentDoorController(doors, modes, runs,
            Clock.fixed(Instant.parse("2026-12-20T05:00:00Z"), ZoneOffset.UTC));

    private final DoorRegistry.Door console = new DoorRegistry.Door(CONSOLE_ID, TENANT, "agent-console",
            "Agent console", true, "agent-console", DoorSetting.WATCH, true, 1L,
            Instant.parse("2026-12-20T04:00:00Z"), "sub-1", "gw-admin", "Trying the console first", true);
    private final DoorRegistry.Door direct = new DoorRegistry.Door(DIRECT_ID, TENANT, "mcp-client-stateful",
            "Direct tool calls", false, "agent-console", DoorSetting.FOLLOW, true, 1L,
            Instant.parse("2026-12-20T04:10:00Z"), "sub-1", "gw-admin", "Direct calls from the CLI", true);

    private static MockHttpServletRequest signedIn() {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "gw-admin", TENANT));
        return r;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(ResponseEntity<?> r) {
        return (Map<String, Object>) r.getBody();
    }

    @BeforeEach
    void setUp() {
        when(modes.current(TENANT)).thenReturn(new ModeView(TENANT, "on", 4L, null, null, null, true, List.of()));
        when(modes.modeFor(TENANT)).thenReturn(new StepMode(TENANT, IntentMode.ON, 4L, StepMode.Source.STORED));
        when(doors.doors(TENANT)).thenReturn(List.of(console, direct));
        when(doors.removed(TENANT)).thenReturn(List.of());
        when(doors.isDefault("agent-console")).thenReturn(true);
        when(doors.byId(TENANT, DIRECT_ID)).thenReturn(Optional.of(direct));
        when(runs.countDoorsSince(eq(TENANT), any(), anyInt())).thenReturn(List.of(
                new Object[]{"agent-console", 12L}, new Object[]{"support-portal", 3L},
                new Object[]{"", 1L}, new Object[]{"bad app!", 1L}));
    }

    @Test
    @DisplayName("without an admin sign-in every route answers 401 and reads or changes nothing")
    void needsSignIn() {
        MockHttpServletRequest none = new MockHttpServletRequest();
        assertThat(controller.list(none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.add(none, null, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.change(none, DIRECT_ID, "\"v1\"", null, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.remove(none, DIRECT_ID, "\"v1\"", null, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.history(none, DIRECT_ID, 20, null).getStatusCode().value()).isEqualTo(401);
        verifyNoInteractions(doors, runs);
    }

    @Test
    @DisplayName("the list: each door with the state its steps run in now and where it comes from, the apps seen "
            + "that aren't doors, and the tenant's own state")
    void list() {
        ResponseEntity<?> r = controller.list(signedIn());
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        Map<String, Object> b = body(r);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) b.get("doors");
        assertThat(rows).hasSize(2);
        assertThat(rows.get(0)).containsEntry("app", "agent-console").containsEntry("default", true)
                .containsEntry("setting", "watch").containsEntry("inForce", "watch")
                .containsEntry("inForceFrom", "door").containsEntry("approvalsChannelName", "Agent console")
                .containsEntry("changedBy", "gw-admin").containsEntry("version", 1L);
        assertThat(rows.get(1)).containsEntry("app", "mcp-client-stateful").containsEntry("default", false)
                .containsEntry("setting", "follow").containsEntry("inForce", "on")
                .containsEntry("inForceFrom", "tenant").containsEntry("takesWords", false)
                .containsEntry("approvalsChannel", "agent-console");
        assertThat(b.get("seen")).isEqualTo(List.of(Map.of("app", "support-portal", "runs", 3L)));
        assertThat(b).containsEntry("seenDays", 30L).containsEntry("maxDoors", 50);
        @SuppressWarnings("unchecked")
        Map<String, Object> tenant = (Map<String, Object>) b.get("tenant");
        assertThat(tenant).containsEntry("state", "on").containsEntry("version", 4L);
        assertThat(String.valueOf(b)).doesNotContain(TENANT);
    }

    @Test
    @DisplayName("apps seen that can't be read: the list still answers, with none")
    void seenUnreadable() {
        when(runs.countDoorsSince(eq(TENANT), any(), anyInt())).thenThrow(new IllegalStateException("db down"));
        ResponseEntity<?> r = controller.list(signedIn());
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(body(r).get("seen")).isEqualTo(List.of());
    }

    @Test
    @DisplayName("adding a door: 201 with its version as the ETag; a refusal reads as the registry's plain words")
    void add() {
        when(doors.add(eq(TENANT), any(), eq("sub-1"), eq("gw-admin"), eq("req-1")))
                .thenReturn(new DoorRegistry.Saved(direct));
        ResponseEntity<?> r = controller.add(signedIn(), "req-1", new IntentDoorController.DoorRequest(
                "mcp-client-stateful", "Direct tool calls", false, "agent-console", "follow",
                "Direct calls from CLI", null, null));
        assertThat(r.getStatusCode().value()).isEqualTo(201);
        assertThat(r.getHeaders().getETag()).isEqualTo("\"v1\"");
        assertThat(body(r)).containsEntry("id", DIRECT_ID.toString());

        when(doors.add(eq(TENANT), any(), any(), any(), any()))
                .thenReturn(new DoorRegistry.Invalid(DoorRegistry.BAD_NAME));
        ResponseEntity<?> bad = controller.add(signedIn(), null, new IntentDoorController.DoorRequest("x", "",
                false, null, "on", "a good reason here", null, null));
        assertThat(bad.getStatusCode().value()).isEqualTo(400);
        assertThat(body(bad)).containsEntry("error", DoorRegistry.BAD_NAME);

        when(doors.add(eq(TENANT), any(), any(), any(), any()))
                .thenReturn(new DoorRegistry.Refused(DoorRegistry.EXISTS));
        assertThat(controller.add(signedIn(), "bad id with spaces", new IntentDoorController.DoorRequest("x", "X",
                false, null, "on", "a good reason here", null, null)).getStatusCode().value()).isEqualTo(409);

        when(doors.add(eq(TENANT), any(), any(), any(), any())).thenReturn(new DoorRegistry.NotLinked());
        assertThat(controller.add(signedIn(), null, new IntentDoorController.DoorRequest("x", "X", false, null,
                "on", "a good reason here", null, null)).getStatusCode().value()).isEqualTo(403);

        when(doors.add(eq(TENANT), any(), any(), any(), any())).thenReturn(new DoorRegistry.Unavailable());
        ResponseEntity<?> down = controller.add(signedIn(), null, new IntentDoorController.DoorRequest("x", "X",
                false, null, "on", "a good reason here", null, null));
        assertThat(down.getStatusCode().value()).isEqualTo(503);
        assertThat(down.getHeaders().getFirst("Retry-After")).isEqualTo("5");
        assertThat(controller.add(signedIn(), null, null).getStatusCode().value()).isEqualTo(400);
    }

    @Test
    @DisplayName("step 61: a door's time zone: shown on the list (UTC when it has none), passed on as the admin "
            + "wrote it, and a name the gateway doesn't know refused in plain words")
    void timeZone() {
        DoorRegistry.Door india = new DoorRegistry.Door(DIRECT_ID, TENANT, "mcp-client-stateful",
                "Direct tool calls", false, "agent-console", DoorSetting.FOLLOW, true, 2L,
                Instant.parse("2026-12-20T04:20:00Z"), "sub-1", "gw-admin", "Calls read in India time", true,
                "Asia/Kolkata");
        when(doors.doors(TENANT)).thenReturn(List.of(console, india));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) body(controller.list(signedIn())).get("doors");
        assertThat(rows.get(0)).containsEntry("timeZone", "UTC");
        assertThat(rows.get(1)).containsEntry("timeZone", "Asia/Kolkata");

        when(doors.byId(TENANT, DIRECT_ID)).thenReturn(Optional.of(india));
        when(doors.change(eq(TENANT), eq(DIRECT_ID), eq(2L), any(), any(), any(), any()))
                .thenReturn(new DoorRegistry.Invalid(DoorRegistry.BAD_ZONE));
        ResponseEntity<?> bad = controller.change(signedIn(), DIRECT_ID, "\"v2\"", null,
                new IntentDoorController.DoorRequest(null, null, null, null, null, "a good reason here", "IST", null));
        assertThat(bad.getStatusCode().value()).isEqualTo(400);
        assertThat(body(bad)).containsEntry("error", DoorRegistry.BAD_ZONE);
        verify(doors).change(eq(TENANT), eq(DIRECT_ID), eq(2L), argThat(e -> "IST".equals(e.timeZone())), any(),
                any(), any());
    }

    @Test
    @DisplayName("step 73: what a new message does: shown on the list (end-earlier when the door has none), passed on "
            + "as the admin wrote it, and a value the gateway doesn't know refused in plain words")
    void newerMessage() {
        DoorRegistry.Door holds = new DoorRegistry.Door(DIRECT_ID, TENANT, "support-portal", "Support portal", true,
                "support-portal", DoorSetting.FOLLOW, true, 2L, Instant.parse("2026-12-21T04:20:00Z"), "sub-1",
                "gw-admin", "One answer at a time", true, null, NewerMessage.ONE_AT_A_TIME);
        when(doors.doors(TENANT)).thenReturn(List.of(console, holds));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) body(controller.list(signedIn())).get("doors");
        assertThat(rows.get(0)).containsEntry("newerMessage", "end-earlier");
        assertThat(rows.get(1)).containsEntry("newerMessage", "one-at-a-time");

        when(doors.byId(TENANT, DIRECT_ID)).thenReturn(Optional.of(holds));
        when(doors.change(eq(TENANT), eq(DIRECT_ID), eq(2L), any(), any(), any(), any()))
                .thenReturn(new DoorRegistry.Invalid(DoorRegistry.BAD_NEWER));
        ResponseEntity<?> bad = controller.change(signedIn(), DIRECT_ID, "\"v2\"", null,
                new IntentDoorController.DoorRequest(null, null, null, null, null, "a good reason here", null,
                        "queue"));
        assertThat(bad.getStatusCode().value()).isEqualTo(400);
        assertThat(body(bad)).containsEntry("error", DoorRegistry.BAD_NEWER);
        verify(doors).change(eq(TENANT), eq(DIRECT_ID), eq(2L), argThat(e -> "queue".equals(e.newerMessage())), any(),
                any(), any());

        when(doors.add(eq(TENANT), any(), any(), any(), any())).thenReturn(new DoorRegistry.Saved(holds));
        ResponseEntity<?> added = controller.add(signedIn(), null, new IntentDoorController.DoorRequest(
                "support-portal", "Support portal", true, null, "follow", "One answer at a time", null,
                "one-at-a-time"));
        assertThat(added.getStatusCode().value()).isEqualTo(201);
        assertThat(body(added)).containsEntry("newerMessage", "one-at-a-time");
        verify(doors).add(eq(TENANT), argThat(e -> "one-at-a-time".equals(e.newerMessage())), any(), any(), any());
    }

    @Test
    @DisplayName("changing or removing a door needs the version it was read at: none 428, an old one 412 with the door "
            + "now")
    void versions() {
        assertThat(controller.change(signedIn(), DIRECT_ID, null, null, new IntentDoorController.DoorRequest(null,
                null, null, null, "on", "a good reason here", null, null)).getStatusCode().value()).isEqualTo(428);
        assertThat(controller.change(signedIn(), DIRECT_ID, "W/\"v1\"", null, null).getStatusCode().value())
                .isEqualTo(428);
        assertThat(controller.remove(signedIn(), DIRECT_ID, "*", null, null).getStatusCode().value()).isEqualTo(428);
        verify(doors, never()).change(any(), any(), anyLong(), any(), any(), any(), any());

        when(doors.change(eq(TENANT), eq(DIRECT_ID), eq(0L), any(), any(), any(), any()))
                .thenReturn(new DoorRegistry.Conflict(direct));
        ResponseEntity<?> stale = controller.change(signedIn(), DIRECT_ID, "\"v0\"", "req-2",
                new IntentDoorController.DoorRequest(null, null, null, null, "on", "a good reason here", null, null));
        assertThat(stale.getStatusCode().value()).isEqualTo(412);
        assertThat(stale.getHeaders().getETag()).isEqualTo("\"v1\"");
        assertThat(body(stale)).containsEntry("error", IntentDoorController.CHANGED_ELSEWHERE);

        when(doors.change(eq(TENANT), eq(DIRECT_ID), eq(1L), any(), any(), any(), any()))
                .thenReturn(new DoorRegistry.Saved(direct));
        assertThat(controller.change(signedIn(), DIRECT_ID, "\"v1\"", null, new IntentDoorController.DoorRequest(
                        null, null, null, null, "on", "a good reason here", null, null))
                .getStatusCode().value()).isEqualTo(200);

        when(doors.remove(eq(TENANT), eq(DIRECT_ID), eq(1L), anyString(), any(), any(), any()))
                .thenReturn(new DoorRegistry.Refused(DoorRegistry.DEFAULT_REMOVE));
        ResponseEntity<?> refused = controller.remove(signedIn(), DIRECT_ID, "\"v1\"", null,
                new IntentDoorController.RemoveRequest("a good reason here"));
        assertThat(refused.getStatusCode().value()).isEqualTo(409);
        assertThat(body(refused)).containsEntry("error", DoorRegistry.DEFAULT_REMOVE);

        when(doors.change(eq(TENANT), eq(CONSOLE_ID), eq(1L), any(), any(), any(), any()))
                .thenReturn(new DoorRegistry.NotFound());
        assertThat(controller.change(signedIn(), CONSOLE_ID, "\"v1\"", null, new IntentDoorController.DoorRequest(
                        null, null, null, null, "on", "a good reason here", null, null))
                .getStatusCode().value()).isEqualTo(404);
    }

    @Test
    @DisplayName("a door's history: only a door of the admin's tenant, newest first, with the next page link")
    void history() {
        DoorRegistry.HistoryEntry e = new DoorRegistry.HistoryEntry(UUID.randomUUID(), "ADDED",
                List.of("name", "words", "channel", "setting"), "Direct tool calls", false, "agent-console",
                "follow", null, "active", 1L, Instant.parse("2026-12-20T04:10:00Z"), "gw-admin", "Direct calls");
        when(doors.history(TENANT, DIRECT_ID, 1, null)).thenReturn(List.of(e));
        ResponseEntity<?> r = controller.history(signedIn(), DIRECT_ID, 1, null);
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(body(r)).containsEntry("next", e.id());
        when(doors.history(TENANT, DIRECT_ID, 20, null)).thenReturn(List.of(e));
        assertThat(body(controller.history(signedIn(), DIRECT_ID, 20, null))).containsEntry("next", null);
        assertThat(controller.history(signedIn(), CONSOLE_ID, 20, null).getStatusCode().value()).isEqualTo(404);
    }

    @Test
    @DisplayName("the version a change names: exactly one strong tag")
    void versionRead() {
        assertThat(IntentDoorController.versionRead("\"v7\"")).contains(7L);
        assertThat(IntentDoorController.versionRead(" \"v0\" ")).contains(0L);
        assertThat(IntentDoorController.versionRead("W/\"v7\"")).isEmpty();
        assertThat(IntentDoorController.versionRead("\"v7\", \"v8\"")).isEmpty();
        assertThat(IntentDoorController.versionRead("*")).isEmpty();
        assertThat(IntentDoorController.versionRead(null)).isEmpty();
    }
}
