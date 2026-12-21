package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * A door's request form for a gateway admin (build order step 77): the form the request reader fills in for every
 * message that comes through the door, as generated from the door's config pack, with its budget and its quality on
 * the pack's example requests. Every route is behind the admin sign-in, and the tenant is always the admin's own.
 * <ul>
 *   <li>GET .../doors/{id}/capture-form: the form (its fields, what it doesn't ask the reader, the examples it shows
 *       and leaves out, its instructions and output form, its budget and fingerprint) and its quality;</li>
 *   <li>POST .../capture-form/measure: measure its quality on the live reader, behind people's requests. It changes
 *       nothing, so it needs no recent sign-in.</li>
 * </ul>
 */
@Slf4j
@RestController
@RequestMapping("/api/admin/intent/doors/{doorId}/capture-form")
public class CaptureFormController {

    static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NO_DOOR = "There's no such door in this tenant.";
    static final String UNAVAILABLE = "The request form can't be read right now. Try again shortly.";
    static final String NO_FORM = "This door has no request form in force, so there's nothing to measure.";
    static final String LEGACY = "The gateway reads every door with its legacy form for now, so this door's generated "
            + "form isn't used yet.";
    static final String NO_EXAMPLES = "This door's request form shows no example requests to measure it with.";
    static final String UNUSABLE = "This door's request form can't be used, so it can't be measured.";
    static final String BUSY = "A request form is being measured. Try again when it finishes.";

    private final DoorRegistry doors;
    private final PackStore packs;
    private final IntentCaptureService capture;
    private final FormQuality quality;
    private final IntentFactsService facts;
    private final IntentProperties properties;

    public CaptureFormController(DoorRegistry doors, PackStore packs, IntentCaptureService capture,
                                 FormQuality quality, IntentFactsService facts, IntentProperties properties) {
        this.doors = doors;
        this.packs = packs;
        this.capture = capture;
        this.quality = quality;
        this.facts = facts;
        this.properties = properties;
    }

    @GetMapping
    public ResponseEntity<?> view(HttpServletRequest request, @PathVariable("doorId") UUID doorId) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Optional<DoorRegistry.Door> door = doors.byId(admin.tenant(), doorId);
        if (door.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_DOOR);
        }
        try {
            PackStore.DoorForms forms = packs.forms(admin.tenant(), door.get().clientId());
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body(forms));
        } catch (RuntimeException e) {
            log.warn("The request form of a door in tenant {} couldn't be read ({})", admin.tenant(),
                    e.getClass().getSimpleName());
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header(HttpHeaders.RETRY_AFTER, "5")
                    .cacheControl(CacheControl.noStore()).body(Map.of("error", UNAVAILABLE));
        }
    }

    @PostMapping("/measure")
    public ResponseEntity<?> measure(HttpServletRequest request, @PathVariable("doorId") UUID doorId) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Optional<DoorRegistry.Door> door = doors.byId(admin.tenant(), doorId);
        if (door.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_DOOR);
        }
        String tenant = admin.tenant();
        String app = door.get().clientId();
        PackStore.DoorForms forms;
        try {
            forms = packs.forms(tenant, app);
        } catch (RuntimeException e) {
            return error(HttpStatus.SERVICE_UNAVAILABLE, UNAVAILABLE);
        }
        if (!forms.any()) {
            return error(HttpStatus.CONFLICT, NO_FORM);
        }
        if (!capture.generatedForms()) {
            return error(HttpStatus.CONFLICT, LEGACY);
        }
        CaptureForm form = capture.formFor(forms);
        if (!form.usable()) {
            return error(HttpStatus.CONFLICT, UNUSABLE);
        }
        if (form.examples().stream().noneMatch(e -> e.why() == null)) {
            return error(HttpStatus.CONFLICT, NO_EXAMPLES);
        }
        DoorKinds kinds = facts.kindsForDoor(tenant, app);
        DoorLimits limits = DoorLimits.orGateway(facts.limitsForDoor(tenant, app), properties);
        if (!quality.start(forms, kinds, limits.namedMost())) {
            return error(HttpStatus.CONFLICT, BUSY);
        }
        log.info("A gateway admin in tenant {} asked for a door's request form to be measured", tenant);
        return ResponseEntity.status(HttpStatus.ACCEPTED).cacheControl(CacheControl.noStore())
                .body(Map.of("quality", quality(quality.result(form.version()))));
    }

    /** The page's view of a door's request form. */
    Map<String, Object> body(PackStore.DoorForms forms) {
        Map<String, Object> out = new LinkedHashMap<>();
        boolean generated = capture.generatedForms();
        out.put("readsWith", generated ? "generated" : "legacy");
        if (!forms.any()) {
            out.put("source", "none");
            return out;
        }
        CaptureForm form = capture.formFor(forms);
        out.put("source", form.source() == CaptureForm.Source.GENERATED ? "generated" : "legacy");
        out.put("fingerprint", fingerprint(form.version()));
        out.put("usable", form.usable());
        out.put("problems", form.problems());
        CaptureForm.Budget b = form.budget();
        Map<String, Object> budget = new LinkedHashMap<>();
        budget.put("seconds", b.timeout().toMillis() / 1000.0);
        budget.put("secondsFrom", b.secondsFromPack() ? "pack" : "gateway");
        budget.put("gatewaySeconds", b.gatewayTimeout().toMillis() / 1000.0);
        budget.put("tokens", b.tokens());
        budget.put("tokensFrom", b.tokensFromPack() ? "pack" : "gateway");
        budget.put("gatewayTokens", b.gatewayTokens());
        out.put("budget", budget);
        List<Map<String, Object>> fields = new ArrayList<>();
        for (CaptureForm.Field f : form.fields()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", f.name());
            m.put("holds", f.holds());
            m.put("from", f.from());
            fields.add(m);
        }
        out.put("fields", fields);
        List<Map<String, Object>> notRead = new ArrayList<>();
        for (CaptureForm.NotAsked n : form.notAsked()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("part", n.part());
            m.put("form", n.form());
            m.put("why", n.why());
            notRead.add(m);
        }
        out.put("notRead", notRead);
        List<Map<String, Object>> used = new ArrayList<>();
        List<Map<String, Object>> leftOut = new ArrayList<>();
        for (CaptureForm.Example e : form.examples()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("key", e.key());
            m.put("title", e.title());
            m.put("words", e.words());
            if (e.why() == null) {
                used.add(m);
            } else {
                m.put("why", e.why());
                leftOut.add(m);
            }
        }
        out.put("examples", used);
        out.put("examplesLeftOut", leftOut);
        out.put("instructions", form.prompt());
        out.put("outputForm", form.schemaJson());
        out.put("quality", form.source() == CaptureForm.Source.GENERATED ? quality(quality.result(form.version()))
                : null);
        return out;
    }

    /** A form's quality for the page. */
    static Map<String, Object> quality(FormQuality.Result r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("status", r.status().name().toLowerCase(java.util.Locale.ROOT).replace('_', '-'));
        m.put("done", r.done());
        m.put("of", r.of());
        m.put("exact", r.exact());
        List<Map<String, Object>> misses = new ArrayList<>();
        for (FormQuality.Miss x : r.misses()) {
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("key", x.key());
            one.put("words", x.words());
            one.put("expected", x.expected());
            one.put("got", x.got());
            misses.add(one);
        }
        m.put("misses", misses);
        List<Map<String, Object>> changed = new ArrayList<>();
        for (FormQuality.Changed c : r.changed()) {
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("key", c.key());
            one.put("words", c.words());
            one.put("kept", c.kept());
            changed.add(one);
        }
        m.put("changedByChecks", changed);
        m.put("slowestMs", r.slowestMs());
        m.put("mostTokens", r.mostTokens());
        m.put("at", r.at() == null ? null : r.at().toString());
        m.put("model", r.model());
        m.put("why", r.why());
        return m;
    }

    /** The fingerprint part of a form's version. */
    static String fingerprint(String version) {
        int slash = version == null ? -1 : version.lastIndexOf('/');
        return slash < 0 ? version : version.substring(slash + 1);
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }
}
