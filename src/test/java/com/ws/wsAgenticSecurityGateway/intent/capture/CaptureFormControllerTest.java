package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorSetting;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackSection;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Build order step 77: a door's request form for a gateway admin. Only with an admin sign-in and only the admin's own
 * tenant's doors; the page shows the form the reader fills in (its fields, what it isn't asked, the examples it shows
 * and leaves out, its instructions and output form), its budget and its quality; measuring starts in the background,
 * one at a time, and only for a generated form with examples.
 */
class CaptureFormControllerTest {

    static final String TENANT = "acme";
    static final UUID DOOR_ID = UUID.fromString("00000000-0000-0000-0000-0000000000c1");
    static final PackStore.DoorForms FORMS = new PackStore.DoorForms(Set.of("read", "change", "send"), "finance",
            Map.of("read", "look-up", "change", "order", "send", "send"), null, List.of(),
            CaptureFormGeneratorTest.finance());

    final DoorRegistry doors = mock(DoorRegistry.class);
    final PackStore packs = mock(PackStore.class);
    final IntentFactsService facts = mock(IntentFactsService.class);
    final FormQuality quality = mock(FormQuality.class);
    final IntentProperties props = new IntentProperties();
    final com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds kinds = TestKinds.finance();
    IntentCaptureService capture;
    CaptureFormController controller;

    final DoorRegistry.Door console = new DoorRegistry.Door(DOOR_ID, TENANT, "agent-console", "Agent console", true,
            "agent-console", DoorSetting.FOLLOW, true, 1L, Instant.parse("2026-12-21T04:00:00Z"), "sub-1",
            "gw-admin", "The default door", true);

    @BeforeEach
    void setUp() {
        props.getCapture().setWarmUp(false);
        build();
        when(doors.byId(TENANT, DOOR_ID)).thenReturn(Optional.of(console));
        when(packs.forms(TENANT, "agent-console")).thenReturn(FORMS);
        when(facts.kindsForDoor(TENANT, "agent-console")).thenReturn(kinds);
        when(facts.limitsForDoor(TENANT, "agent-console")).thenReturn(null);
        when(quality.result(any())).thenAnswer(inv -> FormQuality.Result.notMeasured(inv.getArgument(0)));
        when(quality.start(any(), any(), anyInt())).thenReturn(true);
    }

    private void build() {
        capture = new IntentCaptureService(props);
        controller = new CaptureFormController(doors, packs, capture, quality, facts, props);
    }

    static MockHttpServletRequest signedIn() {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "gw-admin", TENANT));
        return r;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> body(ResponseEntity<?> r) {
        return (Map<String, Object>) r.getBody();
    }

    @Test
    @DisplayName("Without an admin sign-in both routes answer 401; another tenant's door, or none, is not found")
    void access() {
        MockHttpServletRequest none = new MockHttpServletRequest();
        assertThat(controller.view(none, DOOR_ID).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.measure(none, DOOR_ID).getStatusCode().value()).isEqualTo(401);
        verifyNoInteractions(doors, packs, quality);
        UUID other = UUID.randomUUID();
        ResponseEntity<?> r = controller.view(signedIn(), other);
        assertThat(r.getStatusCode().value()).isEqualTo(404);
        assertThat(body(r)).containsEntry("error", "There's no such door in this tenant.");
        assertThat(controller.measure(signedIn(), other).getStatusCode().value()).isEqualTo(404);
        verify(quality, never()).start(any(), any(), anyInt());
    }

    @Test
    @DisplayName("The page shows the door's form: fields, examples, instructions, output form, budget and quality")
    @SuppressWarnings("unchecked")
    void view() {
        ResponseEntity<?> r = controller.view(signedIn(), DOOR_ID);
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        Map<String, Object> b = body(r);
        CaptureForm form = capture.formFor(FORMS);
        assertThat(b).containsEntry("readsWith", "generated").containsEntry("source", "generated")
                .containsEntry("usable", true).containsEntry("problems", List.of())
                .containsEntry("fingerprint", form.version().substring("form-v1/".length()))
                .containsEntry("instructions", form.prompt()).containsEntry("outputForm", form.schemaJson());
        assertThat((Map<String, Object>) b.get("budget")).containsEntry("seconds", 4.0)
                .containsEntry("secondsFrom", "pack").containsEntry("gatewaySeconds", 4.0)
                .containsEntry("tokens", 256).containsEntry("tokensFrom", "pack").containsEntry("gatewayTokens", 256);
        List<Map<String, Object>> fields = (List<Map<String, Object>>) b.get("fields");
        assertThat(fields).extracting(m -> m.get("name")).containsExactly("mode", "targets", "unnamedTargets",
                "direction", "quantity", "sendAsked", "recipient");
        assertThat(fields.get(3)).containsEntry("from", List.of("Place an order"));
        assertThat((List<?>) b.get("notRead")).isEmpty();
        List<Map<String, Object>> examples = (List<Map<String, Object>>) b.get("examples");
        assertThat(examples).hasSize(12).allSatisfy(e -> assertThat(e).containsOnlyKeys("key", "title", "words"));
        assertThat((List<?>) b.get("examplesLeftOut")).isEmpty();
        assertThat((Map<String, Object>) b.get("quality")).containsEntry("status", "not-measured")
                .containsEntry("done", 0).containsEntry("misses", List.of());
    }

    @Test
    @DisplayName("Examples the form leaves out and parts the reader isn't asked for are listed, with why")
    @SuppressWarnings("unchecked")
    void leftOut() {
        PackStore.DoorForms noOrder = new PackStore.DoorForms(Set.of("read", "send"), "finance", FORMS.actions(),
                null, List.of(), CaptureFormGeneratorTest.without(FORMS.items(), PackSection.FORM, "order"));
        when(packs.forms(TENANT, "agent-console")).thenReturn(noOrder);
        Map<String, Object> b = body(controller.view(signedIn(), DOOR_ID));
        List<Map<String, Object>> left = (List<Map<String, Object>>) b.get("examplesLeftOut");
        assertThat(left).extracting(m -> m.get("key")).containsExactly("order-on-condition", "sell-shares");
        assertThat(left.get(0)).containsEntry("why", "It asks for a change, and the door has no request form for one "
                + "in force.");
        assertThat((List<?>) b.get("examples")).hasSize(10);
    }

    @Test
    @DisplayName("A door with no pack shows no form; a gateway set to the legacy form shows that, unmeasured")
    @SuppressWarnings("unchecked")
    void noneAndLegacy() {
        when(packs.forms(TENANT, "agent-console")).thenReturn(PackStore.DoorForms.NONE);
        assertThat(body(controller.view(signedIn(), DOOR_ID))).containsExactly(Map.entry("readsWith", "generated"),
                Map.entry("source", "none"));
        when(packs.forms(TENANT, "agent-console")).thenReturn(FORMS);
        props.getCapture().setForm("legacy");
        build();
        Map<String, Object> b = body(controller.view(signedIn(), DOOR_ID));
        assertThat(b).containsEntry("readsWith", "legacy").containsEntry("source", "legacy")
                .containsEntry("fingerprint", CaptureFormController.fingerprint(capture.legacyForm().version()))
                .containsEntry("quality", null);
        assertThat((Map<String, Object>) b.get("budget")).containsEntry("secondsFrom", "gateway")
                .containsEntry("tokensFrom", "gateway");
        assertThat((List<?>) b.get("examples")).isEmpty();
    }

    @Test
    @DisplayName("A store that can't be read answers 503 with when to try again")
    void unavailable() {
        when(packs.forms(TENANT, "agent-console")).thenThrow(new IllegalStateException("down"));
        ResponseEntity<?> r = controller.view(signedIn(), DOOR_ID);
        assertThat(r.getStatusCode().value()).isEqualTo(503);
        assertThat(r.getHeaders().getFirst("Retry-After")).isEqualTo("5");
        assertThat(body(r)).containsEntry("error", "The request form can't be read right now. Try again shortly.");
        assertThat(controller.measure(signedIn(), DOOR_ID).getStatusCode().value()).isEqualTo(503);
    }

    @Test
    @DisplayName("Measuring starts in the background with the door's kinds and limits, and answers 202")
    @SuppressWarnings("unchecked")
    void measure() {
        ResponseEntity<?> r = controller.measure(signedIn(), DOOR_ID);
        assertThat(r.getStatusCode().value()).isEqualTo(202);
        assertThat((Map<String, Object>) body(r).get("quality")).containsKey("status");
        verify(quality).start(eq(FORMS), eq(kinds), eq(props.getCapture().getMaxTargets()));
    }

    @Test
    @DisplayName("Measuring is refused, in plain words, when there's nothing to measure or one is under way")
    void measureRefused() {
        when(quality.start(any(), any(), anyInt())).thenReturn(false);
        refused(CaptureFormController.BUSY);

        when(packs.forms(TENANT, "agent-console")).thenReturn(PackStore.DoorForms.NONE);
        refused(CaptureFormController.NO_FORM);

        when(packs.forms(TENANT, "agent-console")).thenReturn(new PackStore.DoorForms(FORMS.parts(), FORMS.pack(),
                FORMS.actions(), null, List.of(), FORMS.items().stream()
                .filter(i -> i.section() != PackSection.EXAMPLE).toList()));
        refused(CaptureFormController.NO_EXAMPLES);

        when(packs.forms(TENANT, "agent-console")).thenReturn(new PackStore.DoorForms(FORMS.parts(), FORMS.pack(),
                FORMS.actions(), null, List.of(), FORMS.items().stream()
                .filter(i -> i.section() != PackSection.FORM).toList()));
        refused(CaptureFormController.UNUSABLE);

        when(packs.forms(TENANT, "agent-console")).thenReturn(FORMS);
        props.getCapture().setForm("legacy");
        build();
        refused(CaptureFormController.LEGACY);
    }

    private void refused(String why) {
        ResponseEntity<?> r = controller.measure(signedIn(), DOOR_ID);
        assertThat(r.getStatusCode().value()).as(why).isEqualTo(409);
        assertThat(body(r)).containsEntry("error", why);
    }

    @Test
    @DisplayName("A form's quality for the page: where it stands, the misses and the examples the checks change")
    @SuppressWarnings("unchecked")
    void qualityShown() {
        FormQuality.Result r = new FormQuality.Result(FormQuality.Status.MEASURED, "form-v1/x", 12, 12, 11,
                List.of(new FormQuality.Miss("sell-shares", "sell 3 shares of Intel", "change, names INTC, goes SELL",
                        "change, names INTC, goes BUY")), List.of(new FormQuality.Changed("k", "w", "read")), 900,
                70, Instant.parse("2026-12-21T05:00:00Z"), "qwen3.5-4b-q4km", null);
        Map<String, Object> m = CaptureFormController.quality(r);
        assertThat(m).containsEntry("status", "measured").containsEntry("exact", 11).containsEntry("of", 12)
                .containsEntry("slowestMs", 900L).containsEntry("mostTokens", 70)
                .containsEntry("at", "2026-12-21T05:00:00Z").containsEntry("model", "qwen3.5-4b-q4km");
        assertThat((List<Map<String, Object>>) m.get("misses")).singleElement()
                .satisfies(x -> assertThat(x).containsEntry("got", "change, names INTC, goes BUY"));
        assertThat((List<Map<String, Object>>) m.get("changedByChecks")).singleElement()
                .satisfies(x -> assertThat(x).containsEntry("kept", "read"));
        assertThat(CaptureFormController.quality(FormQuality.Result.notMeasured("v"))).containsEntry("status",
                "not-measured").containsEntry("at", null);
        assertThat(CaptureFormController.fingerprint("form-v1/abc")).isEqualTo("abc");
        assertThat(CaptureFormController.fingerprint("capture-v1")).isEqualTo("capture-v1");
    }
}
