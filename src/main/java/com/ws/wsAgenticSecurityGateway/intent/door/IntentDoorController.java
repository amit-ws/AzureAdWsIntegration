package com.ws.wsAgenticSecurityGateway.intent.door;

import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.mode.ModeView;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunRepository;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

import java.time.Clock;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The tenant's doors for a gateway admin (build order step 44). Every route is behind the admin sign-in, the tenant is
 * always the admin's own, and a change also needs a recent sign-in (checked before it gets here).
 * <ul>
 *   <li>GET /api/admin/intent/doors: the doors with the state each one's steps run in now and where it comes from, the
 *       removed doors, the sign-in apps seen in the last 30 days that aren't doors, and the tenant's own state;</li>
 *   <li>POST /api/admin/intent/doors: add a door for a sign-in app, or bring a removed one back;</li>
 *   <li>PUT /api/admin/intent/doors/{id}: change a door, sending back its {@code ETag} as {@code If-Match};</li>
 *   <li>POST /api/admin/intent/doors/{id}/remove: remove a door, with its {@code ETag} as {@code If-Match};</li>
 *   <li>GET /api/admin/intent/doors/{id}/history: the door's changes, newest first, a page at a time.</li>
 * </ul>
 */
@Slf4j
@RestController
@RequestMapping("/api/admin/intent/doors")
public class IntentDoorController {

    static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String RELOAD_FIRST = "Reload the doors before changing one.";
    static final String CHANGED_ELSEWHERE = "Someone else changed this door. Reload the doors and try again.";
    static final String NOT_LINKED = "This tenant has no sign-in set up, so its doors can't be changed here.";
    static final String NOT_FOUND = "There's no such door in this tenant.";
    static final String BAD_BODY = "Give the door's app id, a name, its intent setting and a reason of 10 to 500 "
            + "characters.";
    static final String BAD_PAGE = "That page link isn't valid. Open the history again.";
    static final String UNAVAILABLE = "The doors can't be changed right now. Try again shortly.";
    static final Duration SEEN_WINDOW = Duration.ofDays(30);
    static final int SEEN_MAX = 20;

    private static final Pattern VERSION_TAG = Pattern.compile("\"v(\\d{1,18})\"");
    private static final Pattern REQUEST_ID = Pattern.compile("[A-Za-z0-9._:-]{1,64}");

    /**
     * What an admin sends: the app (when adding), the door's name, words, approvals channel, setting, time zone (build
     * order step 61; left out keeps it, blank sets UTC), what a new message does while an answer runs (build order step
     * 73: "end-earlier" or "one-at-a-time"; left out keeps it, blank ends earlier steps), and why.
     */
    public record DoorRequest(String app, String name, Boolean takesWords, String approvalsChannel, String setting,
                              String reason, String timeZone, String newerMessage) {
    }

    /** Why a door is removed. */
    public record RemoveRequest(String reason) {
    }

    private final DoorRegistry doors;
    private final IntentModeService modes;
    private final IntentRunRepository runs;
    private final Clock clock;

    @Autowired
    public IntentDoorController(DoorRegistry doors, IntentModeService modes, IntentRunRepository runs) {
        this(doors, modes, runs, Clock.systemUTC());
    }

    IntentDoorController(DoorRegistry doors, IntentModeService modes, IntentRunRepository runs, Clock clock) {
        this.doors = doors;
        this.modes = modes;
        this.runs = runs;
        this.clock = clock;
    }

    @GetMapping
    public ResponseEntity<?> list(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        String tenant = admin.tenant();
        ModeView tenantView = modes.current(tenant);
        List<DoorRegistry.Door> active = doors.doors(tenant);
        List<DoorRegistry.Door> removed = doors.removed(tenant);
        Map<String, String> names = new LinkedHashMap<>();
        active.forEach(d -> names.put(d.clientId(), d.name()));

        Map<String, Object> tenantPart = new LinkedHashMap<>();
        tenantPart.put("state", tenantView.state());
        tenantPart.put("version", tenantView.version());
        tenantPart.put("flags", tenantView.flags());

        List<Map<String, Object>> doorRows = new ArrayList<>();
        for (DoorRegistry.Door d : active) {
            doorRows.add(view(tenant, d, names));
        }
        List<Map<String, Object>> removedRows = new ArrayList<>();
        for (DoorRegistry.Door d : removed) {
            removedRows.add(view(tenant, d, names));
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("tenant", tenantPart);
        body.put("doors", doorRows);
        body.put("removed", removedRows);
        body.put("seen", seen(tenant, active, removed));
        body.put("seenDays", SEEN_WINDOW.toDays());
        body.put("maxDoors", DoorRegistry.MAX_DOORS);
        if (doors.refreshFailingSince() != null) {
            body.put("stale", true);
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    @PostMapping
    public ResponseEntity<?> add(HttpServletRequest request,
                                 @RequestHeader(value = "X-Request-Id", required = false) String requestId,
                                 @RequestBody(required = false) DoorRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        if (body == null) {
            return error(HttpStatus.BAD_REQUEST, BAD_BODY);
        }
        DoorRegistry.Result result = doors.add(admin.tenant(), new DoorRegistry.Edit(body.app(), body.name(),
                body.takesWords(), body.approvalsChannel(), body.setting(), body.reason(), body.timeZone(),
                body.newerMessage()), admin.sub(),
                admin.username(), requestId(requestId));
        return answer(admin.tenant(), result, HttpStatus.CREATED);
    }

    @PutMapping("/{id}")
    public ResponseEntity<?> change(HttpServletRequest request, @PathVariable("id") UUID id,
                                    @RequestHeader(value = HttpHeaders.IF_MATCH, required = false) String ifMatch,
                                    @RequestHeader(value = "X-Request-Id", required = false) String requestId,
                                    @RequestBody(required = false) DoorRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Optional<Long> read = versionRead(ifMatch);
        if (read.isEmpty()) {
            return error(HttpStatus.PRECONDITION_REQUIRED, RELOAD_FIRST);
        }
        if (body == null) {
            return error(HttpStatus.BAD_REQUEST, BAD_BODY);
        }
        DoorRegistry.Result result = doors.change(admin.tenant(), id, read.get(), new DoorRegistry.Edit(null,
                body.name(), body.takesWords(), body.approvalsChannel(), body.setting(), body.reason(), body.timeZone(),
                body.newerMessage()),
                admin.sub(), admin.username(), requestId(requestId));
        return answer(admin.tenant(), result, HttpStatus.OK);
    }

    @PostMapping("/{id}/remove")
    public ResponseEntity<?> remove(HttpServletRequest request, @PathVariable("id") UUID id,
                                    @RequestHeader(value = HttpHeaders.IF_MATCH, required = false) String ifMatch,
                                    @RequestHeader(value = "X-Request-Id", required = false) String requestId,
                                    @RequestBody(required = false) RemoveRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Optional<Long> read = versionRead(ifMatch);
        if (read.isEmpty()) {
            return error(HttpStatus.PRECONDITION_REQUIRED, RELOAD_FIRST);
        }
        DoorRegistry.Result result = doors.remove(admin.tenant(), id, read.get(), body == null ? null : body.reason(),
                admin.sub(), admin.username(), requestId(requestId));
        return answer(admin.tenant(), result, HttpStatus.OK);
    }

    @GetMapping("/{id}/history")
    public ResponseEntity<?> history(HttpServletRequest request, @PathVariable("id") UUID id,
                                     @RequestParam(defaultValue = "20") int limit,
                                     @RequestParam(required = false) UUID before) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        if (doors.byId(admin.tenant(), id).isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NOT_FOUND);
        }
        int size = Math.max(1, Math.min(limit, DoorRegistry.MAX_PAGE));
        List<DoorRegistry.HistoryEntry> entries = doors.history(admin.tenant(), id, size, before);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("entries", entries);
        body.put("next", entries.size() < size ? null : entries.get(entries.size() - 1).id());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    /** A body that can't be read gets the same plain answer as one with bad values. */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> unreadable(HttpMessageNotReadableException e) {
        return error(HttpStatus.BAD_REQUEST, BAD_BODY);
    }

    /** A door id or page link that isn't an id: no such door, or a page link to open again. */
    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<Map<String, String>> badId(MethodArgumentTypeMismatchException e) {
        return "before".equals(e.getName()) ? error(HttpStatus.BAD_REQUEST, BAD_PAGE)
                : error(HttpStatus.NOT_FOUND, NOT_FOUND);
    }

    private ResponseEntity<?> answer(String tenant, DoorRegistry.Result result, HttpStatus savedStatus) {
        if (result instanceof DoorRegistry.Saved saved) {
            return door(tenant, saved.door(), savedStatus);
        }
        if (result instanceof DoorRegistry.Unchanged unchanged) {
            return door(tenant, unchanged.door(), HttpStatus.OK);
        }
        if (result instanceof DoorRegistry.Conflict conflict) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("error", CHANGED_ELSEWHERE);
            out.put("current", view(tenant, conflict.current(), names(tenant)));
            return ResponseEntity.status(HttpStatus.PRECONDITION_FAILED).eTag(tag(conflict.current().version()))
                    .cacheControl(CacheControl.noStore()).body(out);
        }
        if (result instanceof DoorRegistry.NotFound) {
            return error(HttpStatus.NOT_FOUND, NOT_FOUND);
        }
        if (result instanceof DoorRegistry.NotLinked) {
            return error(HttpStatus.FORBIDDEN, NOT_LINKED);
        }
        if (result instanceof DoorRegistry.Invalid invalid) {
            return error(HttpStatus.BAD_REQUEST, invalid.message());
        }
        if (result instanceof DoorRegistry.Refused refused) {
            return error(HttpStatus.CONFLICT, refused.message());
        }
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header(HttpHeaders.RETRY_AFTER, "5")
                .cacheControl(CacheControl.noStore()).body(Map.of("error", UNAVAILABLE));
    }

    private ResponseEntity<?> door(String tenant, DoorRegistry.Door d, HttpStatus status) {
        return ResponseEntity.status(status).eTag(tag(d.version())).cacheControl(CacheControl.noStore())
                .body(view(tenant, d, names(tenant)));
    }

    private Map<String, String> names(String tenant) {
        Map<String, String> names = new LinkedHashMap<>();
        doors.doors(tenant).forEach(d -> names.put(d.clientId(), d.name()));
        return names;
    }

    /** A door for the page: what it is, the state its steps run in now and where that comes from. */
    private Map<String, Object> view(String tenant, DoorRegistry.Door d, Map<String, String> names) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", d.id().toString());
        m.put("app", d.clientId());
        m.put("name", d.name());
        m.put("default", doors.isDefault(d.clientId()));
        m.put("takesWords", d.takesWords());
        m.put("approvalsChannel", d.approvalsChannel());
        m.put("approvalsChannelName", d.approvalsChannel() == null ? null : names.get(d.approvalsChannel()));
        m.put("setting", d.setting().wire());
        m.put("timeZone", d.timeZoneShown()); // dates and times its kinds of value read (build order step 61)
        // What a new message does while an answer to an earlier one runs (build order step 73).
        m.put("newerMessage", d.newerMessageShown().wire());
        if (d.active()) {
            IntentMode own = d.setting().mode();
            IntentMode inForce = own != null ? own : modes.modeFor(tenant).mode();
            m.put("inForce", inForce == null ? null : inForce.wire());
            m.put("inForceFrom", own != null ? "door" : "tenant");
        }
        m.put("active", d.active());
        m.put("version", d.version());
        m.put("stored", d.stored());
        m.put("changedAt", d.changedAt() == null ? null : d.changedAt().toString());
        m.put("changedBy", d.changedByShown());
        m.put("reason", d.reason());
        if (doors.changedOutside(d.id())) {
            m.put("changedOutside", true);
        }
        return m;
    }

    /** The sign-in apps of the tenant's runs over the last 30 days that aren't doors, the busiest first. */
    private List<Map<String, Object>> seen(String tenant, List<DoorRegistry.Door> active,
                                           List<DoorRegistry.Door> removed) {
        Set<String> known = new HashSet<>();
        active.forEach(d -> known.add(d.clientId()));
        removed.forEach(d -> known.add(d.clientId()));
        List<Map<String, Object>> out = new ArrayList<>();
        try {
            LocalDateTime from = LocalDateTime.ofInstant(clock.instant().minus(SEEN_WINDOW), ZoneOffset.UTC);
            for (Object[] row : runs.countDoorsSince(tenant, from, SEEN_MAX + known.size())) {
                String app = row[0] instanceof String s ? s : null;
                if (app == null || known.contains(app) || !DoorRegistry.CLIENT_ID.matcher(app).matches()) {
                    continue;
                }
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("app", app);
                m.put("runs", row[1] instanceof Number n ? n.longValue() : 0L);
                out.add(m);
                if (out.size() >= SEEN_MAX) {
                    break;
                }
            }
        } catch (RuntimeException e) {
            log.warn("Doors: couldn't read the apps seen in tenant {}'s runs ({})", tenant,
                    e.getClass().getSimpleName());
        }
        return out;
    }

    private static String requestId(String requestId) {
        return requestId != null && REQUEST_ID.matcher(requestId.trim()).matches()
                ? requestId.trim() : UUID.randomUUID().toString();
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }

    static String tag(long version) {
        return "\"v" + version + "\"";
    }

    /** The version a change was made from: exactly one strong tag, as the doors' reads give it. */
    static Optional<Long> versionRead(String ifMatch) {
        if (ifMatch == null) {
            return Optional.empty();
        }
        var m = VERSION_TAG.matcher(ifMatch.trim());
        return m.matches() ? Optional.of(Long.parseLong(m.group(1))) : Optional.empty();
    }
}
