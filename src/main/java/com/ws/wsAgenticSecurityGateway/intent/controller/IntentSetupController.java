package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.service.LabelReviewView;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.List;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * What the intent checks run with, for a gateway admin (engine plan, build order steps 7 and 9). Read-only, behind
 * the admin sign-in like every route under {@code /api/admin/intent}, and always for the tenant the admin's sign-in
 * belongs to.
 * <ul>
 *   <li>GET /api/admin/intent/labels: the tenant's labels from the label store, in every state, and which of the
 *       tenant's tools and skills nobody reviewed ({@link LabelReviewView});</li>
 *   <li>GET /api/admin/intent/labels/{id}/history: one label's history, oldest first (404 for a label of another
 *       tenant, or none);</li>
 *   <li>GET /api/admin/intent/limits: every limit and setting the checks run with, as deployed, and what the
 *       dashboard's direct runs meet right now.</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/admin/intent")
public class IntentSetupController {

    private static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String UNAVAILABLE = "This can't be read right now. Try again shortly.";
    static final String NO_SUCH_LABEL = "There is no such label.";

    /** Where the limits come from today: the gateway's deployment settings (per config pack from M8). */
    static final String DEPLOYMENT = "deployment";

    private final IntentModeService modes;
    private final IntentProperties properties;
    private final LabelReviewView labels;
    /** The doors (build order step 44); none in a bare test. */
    private volatile DoorRegistry doors;

    @Autowired(required = false)
    public void setDoorRegistry(DoorRegistry doors) {
        this.doors = doors;
    }

    public IntentSetupController(IntentModeService modes, IntentProperties properties, LabelReviewView labels) {
        this.modes = modes;
        this.properties = properties;
        this.labels = labels;
    }

    @GetMapping("/labels")
    public ResponseEntity<?> labels(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        try {
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(labels.forTenant(admin.tenant()));
        } catch (RuntimeException e) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).cacheControl(CacheControl.noStore())
                    .body(Map.of("error", UNAVAILABLE));
        }
    }

    @GetMapping("/labels/{id}/history")
    public ResponseEntity<?> labelHistory(@PathVariable("id") String id, HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID labelId;
        try {
            labelId = UUID.fromString(id);
        } catch (IllegalArgumentException e) {
            return notFound();
        }
        try {
            Optional<Map<String, Object>> body = labels.history(admin.tenant(), labelId);
            return body.<ResponseEntity<?>>map(b -> ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(b))
                    .orElseGet(IntentSetupController::notFound);
        } catch (RuntimeException e) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).cacheControl(CacheControl.noStore())
                    .body(Map.of("error", UNAVAILABLE));
        }
    }

    @GetMapping("/limits")
    public ResponseEntity<?> limits(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        IntentMode state = modes.modeFor(admin.tenant()).mode();
        IntentMode strictest = modes.strictest();
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(limitsBody(properties, state, strictest, frontDoors(admin.tenant())));
    }

    /** The doors that take people's words in a tenant, by name and app (build order step 44). */
    private List<Map<String, Object>> frontDoors(String tenant) {
        DoorRegistry d = doors;
        if (d == null) {
            return null;
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (DoorRegistry.Door door : d.doors(tenant)) {
            if (door.takesWords()) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("name", door.name());
                m.put("app", door.clientId());
                out.add(m);
            }
        }
        return out;
    }

    /**
     * The limits as the checks read them, with this tenant's state and what a direct run from the dashboard meets
     * now. Direct runs follow the strictest state of any tenant on this gateway (the dashboard's direct calls carry
     * no sign-in), so they can be refused while this tenant is in Watch only or Off. The limits on each request (open
     * values, calls per value, calls in all and the two lifetimes) are the gateway's own here: each door's config pack
     * may lower them for its requests, shown on that pack's page (build order step 62).
     */
    static Map<String, Object> limitsBody(IntentProperties p, IntentMode state, IntentMode strictest) {
        return limitsBody(p, state, strictest, null);
    }

    /**
     * As above, with the tenant's doors that take people's words (build order step 44); null gives the console alone,
     * the default door.
     */
    static Map<String, Object> limitsBody(IntentProperties p, IntentMode state, IntentMode strictest,
                                          List<Map<String, Object>> frontDoors) {
        Map<String, Object> limits = new LinkedHashMap<>();
        limits.put("sameCallTries", p.getLoopCap());
        limits.put("refusedSteps", p.getRefusalCap());
        limits.put("openTargets", p.getOpenTargetLimit());
        limits.put("stepsPerTarget", p.getPerTargetCalls());
        limits.put("stepsMost", p.getMaxCalls());
        limits.put("approvalWaitSeconds", seconds(p.getApprovalTtl()));
        limits.put("waitingAtOnce", p.getMaxPendingHoldsPerTask());
        limits.put("heldInAll", p.getMaxHoldsPerTask());
        limits.put("heldInputBytes", p.getMaxHeldArgsBytes());
        limits.put("approvalSignInSeconds", seconds(p.getApprovalLoginMaxAge()));
        limits.put("readRequestSeconds", seconds(p.getReadTaskTtl()));
        limits.put("changeRequestSeconds", seconds(p.getWriteTaskTtl()));
        limits.put("frontDoorClient", p.getFrontDoorAzp());
        if (frontDoors == null) {
            Map<String, Object> console = new LinkedHashMap<>();
            console.put("name", p.getFrontDoorName());
            console.put("app", p.getFrontDoorAzp());
            frontDoors = p.getFrontDoorAzp() == null ? List.of() : List.of(console);
        }
        limits.put("frontDoors", frontDoors);
        IntentProperties.Capture c = p.getCapture();
        limits.put("readerWaitMillis", c == null ? null : millis(c.getTimeout()));
        limits.put("newRequestsPerPersonPerMinute", c == null ? null : c.getMaxNewTasksPerPersonPerMinute());

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("state", state == null ? null : state.wire());
        body.put("source", DEPLOYMENT);
        body.put("limits", limits);
        body.put("directRuns", directRuns(strictest));
        return body;
    }

    /** What a direct tool run or resource read from the dashboard meets in this state. */
    static String directRuns(IntentMode strictest) {
        IntentMode s = strictest == null ? IntentMode.ON : strictest; // as the side-door guard reads it
        if (s.enforces()) {
            return "refused";
        }
        return s.readsRequest() ? "recorded" : "allowed";
    }

    private static Long seconds(Duration d) {
        return d == null ? null : d.toSeconds();
    }

    private static Long millis(Duration d) {
        return d == null ? null : d.toMillis();
    }

    private static ResponseEntity<?> notFound() {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).cacheControl(CacheControl.noStore())
                .body(Map.of("error", NO_SUCH_LABEL));
    }

    private static ResponseEntity<Map<String, String>> notSignedIn() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", NOT_SIGNED_IN));
    }
}
