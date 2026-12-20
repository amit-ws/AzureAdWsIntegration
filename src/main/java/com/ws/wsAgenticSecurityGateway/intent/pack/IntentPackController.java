package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * A door's config pack for a gateway admin (build order step 45). Every route is behind the admin sign-in, the tenant
 * is always the admin's own, and a change also needs a recent sign-in (checked before it gets here).
 * <ul>
 *   <li>GET .../doors/{id}/pack: the door's pack, its items by section with where each stands and what it says, the
 *       labels each relies on, what the door reads now, and the shipped packs;</li>
 *   <li>POST .../pack/install: install a shipped pack on the door (every item a draft);</li>
 *   <li>POST .../pack/items/{itemId}/approve: approve one item, with its version as {@code If-Match};</li>
 *   <li>POST .../pack/approve: approve the items listed, each with the version the page showed;</li>
 *   <li>POST .../pack/remove: remove the door's pack (its items stop deciding; their history stays);</li>
 *   <li>GET .../pack/items/{itemId}/history: an item's history, newest first.</li>
 * </ul>
 */
@Slf4j
@RestController
@RequestMapping("/api/admin/intent/doors/{doorId}/pack")
public class IntentPackController {

    static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NO_DOOR = "There's no such door in this tenant.";
    static final String NO_ITEM = "There's no such item in this door's config pack.";
    static final String RELOAD_FIRST = "Reload the config pack before approving an item.";
    static final String CHANGED_ELSEWHERE = "Someone else changed this item. Reload the config pack and try again.";
    static final String BAD_BODY = "Give a reason of 10 to 500 characters.";
    static final String BAD_INSTALL = "Name a shipped config pack and give a reason of 10 to 500 characters.";
    static final String BAD_LIST = "List the items to approve, each with the version the page showed, and give a reason "
            + "of 10 to 500 characters.";
    static final String REMOVED_DOOR = "This door was removed. Bring it back before setting up its config pack.";
    static final String UNAVAILABLE = "The config pack can't be changed right now. Try again shortly.";
    static final String NOT_USED = "This door doesn't take people's requests, so its config pack isn't used until it "
            + "does.";
    static final int MAX_LIST = 200;

    private static final Pattern VERSION_TAG = Pattern.compile("\"v(\\d{1,18})\"");
    private static final Pattern REQUEST_ID = Pattern.compile("[A-Za-z0-9._:-]{1,64}");

    /** Which shipped pack to install, and why. */
    public record InstallRequest(String pack, String reason) {
    }

    /** Why. */
    public record ReasonRequest(String reason) {
    }

    /** One item as the page showed it. */
    public record Seen(UUID id, Long version) {
    }

    /** The items to approve, as the page showed them, and why. */
    public record ApproveRequest(String reason, List<Seen> items) {
    }

    private final DoorRegistry doors;
    private final PackStore packs;

    public IntentPackController(DoorRegistry doors, PackStore packs) {
        this.doors = doors;
        this.packs = packs;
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
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body(admin.tenant(), door.get()));
        } catch (RuntimeException e) {
            log.warn("Config pack of a door in tenant {} couldn't be read ({})", admin.tenant(),
                    e.getClass().getSimpleName());
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header(HttpHeaders.RETRY_AFTER, "5")
                    .cacheControl(CacheControl.noStore())
                    .body(Map.of("error", "The config pack can't be read right now. Try again shortly."));
        }
    }

    @PostMapping("/install")
    public ResponseEntity<?> install(HttpServletRequest request, @PathVariable("doorId") UUID doorId,
                                     @RequestHeader(value = "X-Request-Id", required = false) String requestId,
                                     @RequestBody(required = false) InstallRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        if (body == null || body.pack() == null || body.pack().isBlank()) {
            return error(HttpStatus.BAD_REQUEST, BAD_INSTALL);
        }
        Optional<DoorRegistry.Door> door = doors.byId(admin.tenant(), doorId);
        if (door.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_DOOR);
        }
        if (!door.get().active()) {
            return error(HttpStatus.CONFLICT, REMOVED_DOOR);
        }
        PackStore.Result r = packs.install(admin.tenant(), door.get().clientId(), body.pack(), body.reason(),
                admin.sub(), admin.username(), requestId(requestId));
        return answer(admin.tenant(), door.get(), r, HttpStatus.CREATED);
    }

    @PostMapping("/items/{itemId}/approve")
    public ResponseEntity<?> approve(HttpServletRequest request, @PathVariable("doorId") UUID doorId,
                                     @PathVariable("itemId") UUID itemId,
                                     @RequestHeader(value = HttpHeaders.IF_MATCH, required = false) String ifMatch,
                                     @RequestHeader(value = "X-Request-Id", required = false) String requestId,
                                     @RequestBody(required = false) ReasonRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Optional<DoorRegistry.Door> door = doors.byId(admin.tenant(), doorId);
        if (door.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_DOOR);
        }
        Optional<Long> read = versionRead(ifMatch);
        if (read.isEmpty()) {
            return error(HttpStatus.PRECONDITION_REQUIRED, RELOAD_FIRST);
        }
        if (!door.get().active()) {
            return error(HttpStatus.CONFLICT, REMOVED_DOOR);
        }
        PackStore.Result r = packs.approve(admin.tenant(), door.get().clientId(), itemId, read.get(),
                body == null ? null : body.reason(), admin.sub(), admin.username(), requestId(requestId));
        return answer(admin.tenant(), door.get(), r, HttpStatus.OK);
    }

    @PostMapping("/approve")
    public ResponseEntity<?> approveAll(HttpServletRequest request, @PathVariable("doorId") UUID doorId,
                                        @RequestHeader(value = "X-Request-Id", required = false) String requestId,
                                        @RequestBody(required = false) ApproveRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        if (body == null || body.items() == null || body.items().isEmpty() || body.items().size() > MAX_LIST) {
            return error(HttpStatus.BAD_REQUEST, BAD_LIST);
        }
        Map<UUID, Long> seen = new LinkedHashMap<>();
        for (Seen s : body.items()) {
            if (s == null || s.id() == null || s.version() == null || s.version() < 1) {
                return error(HttpStatus.BAD_REQUEST, BAD_LIST);
            }
            seen.put(s.id(), s.version());
        }
        Optional<DoorRegistry.Door> door = doors.byId(admin.tenant(), doorId);
        if (door.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_DOOR);
        }
        if (!door.get().active()) {
            return error(HttpStatus.CONFLICT, REMOVED_DOOR);
        }
        PackStore.Result r = packs.approveAll(admin.tenant(), door.get().clientId(), seen, body.reason(), admin.sub(),
                admin.username(), requestId(requestId));
        return answer(admin.tenant(), door.get(), r, HttpStatus.OK);
    }

    @PostMapping("/remove")
    public ResponseEntity<?> remove(HttpServletRequest request, @PathVariable("doorId") UUID doorId,
                                    @RequestHeader(value = "X-Request-Id", required = false) String requestId,
                                    @RequestBody(required = false) ReasonRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Optional<DoorRegistry.Door> door = doors.byId(admin.tenant(), doorId);
        if (door.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_DOOR);
        }
        PackStore.Result r = packs.remove(admin.tenant(), door.get().clientId(), body == null ? null : body.reason(),
                admin.sub(), admin.username(), requestId(requestId));
        return answer(admin.tenant(), door.get(), r, HttpStatus.OK);
    }

    @GetMapping("/items/{itemId}/history")
    public ResponseEntity<?> history(HttpServletRequest request, @PathVariable("doorId") UUID doorId,
                                     @PathVariable("itemId") UUID itemId,
                                     @RequestParam(defaultValue = "50") int limit) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Optional<DoorRegistry.Door> door = doors.byId(admin.tenant(), doorId);
        if (door.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_DOOR);
        }
        Optional<IntentPackItemEntity> item = packs.item(admin.tenant(), itemId)
                .filter(i -> i.getDoorClientId().equals(door.get().clientId()));
        if (item.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_ITEM);
        }
        List<Map<String, Object>> entries = new ArrayList<>();
        for (IntentPackEventEntity e : packs.history(admin.tenant(), itemId, limit)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", e.getId());
            m.put("kind", e.getKind());
            m.put("what", what(e.getKind()));
            m.put("itemVersion", e.getItemVersion());
            m.put("by", IntentPackEventEntity.SYSTEM.equals(e.getActorKind()) ? "The gateway"
                    : (e.getActorName() != null && !e.getActorName().isBlank() ? e.getActorName() : e.getActor()));
            m.put("byGateway", IntentPackEventEntity.SYSTEM.equals(e.getActorKind()));
            m.put("reason", e.getReason());
            m.put("at", iso(e.getAt()));
            entries.add(m);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("item", item.get().getTitle());
        body.put("entries", entries);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    /** A body that can't be read gets the same plain answer as one with bad values. */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> unreadable(HttpMessageNotReadableException e) {
        return error(HttpStatus.BAD_REQUEST, BAD_BODY);
    }

    /** A door or item id that isn't an id: no such door or item. */
    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<Map<String, String>> badId(MethodArgumentTypeMismatchException e) {
        return error(HttpStatus.NOT_FOUND, "itemId".equals(e.getName()) ? NO_ITEM : NO_DOOR);
    }

    // ── Answers ─────────────────────────────────────────────────────────────────────────────────────────────

    private ResponseEntity<?> answer(String tenant, DoorRegistry.Door door, PackStore.Result r, HttpStatus done) {
        if (r instanceof PackStore.Done d) {
            Map<String, Object> out = body(tenant, door);
            if (!d.skipped().isEmpty()) {
                out.put("skipped", d.skipped());
            }
            return ResponseEntity.status(d.changed().isEmpty() ? HttpStatus.OK : done)
                    .cacheControl(CacheControl.noStore()).body(out);
        }
        if (r instanceof PackStore.Unchanged) {
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body(tenant, door));
        }
        if (r instanceof PackStore.Conflict c) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("error", CHANGED_ELSEWHERE);
            out.put("currentVersion", c.currentVersion());
            return ResponseEntity.status(HttpStatus.PRECONDITION_FAILED).eTag(tag(c.currentVersion()))
                    .cacheControl(CacheControl.noStore()).body(out);
        }
        if (r instanceof PackStore.NotFound) {
            return error(HttpStatus.NOT_FOUND, NO_ITEM);
        }
        if (r instanceof PackStore.Invalid i) {
            return error(HttpStatus.BAD_REQUEST, i.message());
        }
        if (r instanceof PackStore.Refused f) {
            if (!f.details().isEmpty()) {
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("error", f.message());
                out.put("details", f.details());
                return ResponseEntity.status(HttpStatus.CONFLICT).cacheControl(CacheControl.noStore()).body(out);
            }
            return error(HttpStatus.CONFLICT, f.message());
        }
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header(HttpHeaders.RETRY_AFTER, "5")
                .cacheControl(CacheControl.noStore()).body(Map.of("error", UNAVAILABLE));
    }

    /** The page: the door, its pack by section, what the door reads now, and the shipped packs. */
    Map<String, Object> body(String tenant, DoorRegistry.Door door) {
        PackStore.DoorPack p = packs.door(tenant, door.clientId());
        Map<String, String> titles = new LinkedHashMap<>();
        p.items().forEach(i -> titles.put(i.section().name() + "/" + i.row().getItemKey(), i.row().getTitle()));

        Map<String, Object> doorPart = new LinkedHashMap<>();
        doorPart.put("id", door.id());
        doorPart.put("app", door.clientId());
        doorPart.put("name", door.name());
        doorPart.put("active", door.active());
        doorPart.put("takesWords", door.takesWords());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("door", doorPart);
        if (!door.takesWords() || !door.active()) {
            out.put("note", NOT_USED);
        }
        if (p.pack() != null) {
            Map<String, Object> packPart = new LinkedHashMap<>();
            packPart.put("name", p.pack());
            packPart.put("version", p.packVersion());
            packs.shipped().stream().filter(f -> f.name().equals(p.pack()) && f.packVersion() == p.packVersion())
                    .findFirst().ifPresent(f -> packPart.put("about", f.about()));
            out.put("pack", packPart);
        } else {
            out.put("pack", null);
        }
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("draft", p.count(PackStore.State.DRAFT));
        counts.put("inForce", p.count(PackStore.State.IN_FORCE));
        counts.put("suspended", p.count(PackStore.State.SUSPENDED));
        out.put("counts", counts);
        out.put("reads", reads(p));

        List<Map<String, Object>> sections = new ArrayList<>();
        for (PackSection s : PackSection.values()) {
            List<Map<String, Object>> rows = new ArrayList<>();
            for (PackStore.ItemView i : p.items()) {
                if (i.section() == s) {
                    rows.add(item(i, titles));
                }
            }
            if (rows.isEmpty() && p.pack() == null) {
                continue;
            }
            Map<String, Object> sec = new LinkedHashMap<>();
            sec.put("section", s.name());
            sec.put("title", s.title());
            sec.put("about", s.about());
            sec.put("items", rows);
            sections.add(sec);
        }
        out.put("sections", sections);

        List<Map<String, Object>> shipped = new ArrayList<>();
        for (PackFile f : packs.shipped()) {
            List<PackValidator.Finding> found = packs.shippedChecks(f);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", f.name());
            m.put("version", f.packVersion());
            m.put("about", f.about());
            m.put("items", f.items().size());
            m.put("installable", found.stream().noneMatch(PackValidator.Finding::refuses));
            m.put("checks", checks(found));
            shipped.add(m);
        }
        out.put("shipped", shipped);
        return out;
    }

    /** What the door reads of a request now: the titles of its request forms in force. */
    static List<String> reads(PackStore.DoorPack p) {
        Set<String> forms = new LinkedHashSet<>();
        for (PackStore.ItemView i : p.items()) {
            if (i.section() == PackSection.FORM && i.state() == PackStore.State.IN_FORCE) {
                forms.add(i.row().getTitle());
            }
        }
        return List.copyOf(forms);
    }

    private static Map<String, Object> item(PackStore.ItemView i, Map<String, String> titles) {
        IntentPackItemEntity r = i.row();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId());
        m.put("key", r.getItemKey());
        m.put("title", r.getTitle());
        m.put("version", r.getVersion());
        m.put("state", i.state().name());
        m.put("stateText", switch (i.state()) {
            case DRAFT -> "Waiting for approval";
            case IN_FORCE -> "In force";
            case SUSPENDED -> "Suspended";
        });
        m.put("says", PackSays.lines(i.section(), r.getBody(), titles));
        List<Map<String, Object>> needs = new ArrayList<>();
        for (PackStore.NeedView n : i.needs()) {
            Map<String, Object> nm = new LinkedHashMap<>();
            nm.put("name", n.name());
            nm.put("state", n.state());
            nm.put("decides", n.decides());
            needs.add(nm);
        }
        m.put("needs", needs);
        m.put("canApprove", i.canApprove());
        if (i.causeText() != null) {
            m.put("why", i.causeText());
        }
        m.put("checks", checks(i.checks()));
        if (i.waitsFor() != null) {
            m.put("waitsFor", i.waitsFor());
            m.put("waitsForKey", i.waitsForKey()); // approving several approves that approval item first
        }
        if (i.flagged() != null) {
            m.put("flag", i.flagged());
        }
        if (r.getSuspendedSince() != null && i.state() == PackStore.State.SUSPENDED) {
            m.put("suspendedSince", iso(r.getSuspendedSince()));
        }
        if (r.getApprovedAt() != null) {
            m.put("approvedAt", iso(r.getApprovedAt()));
            m.put("approvedBy", r.getApprovedByName() != null && !r.getApprovedByName().isBlank()
                    ? r.getApprovedByName() : r.getApprovedBy());
        }
        m.put("changedAt", iso(r.getChangedAt()));
        m.put("changedBy", r.getChangedByName() != null && !r.getChangedByName().isBlank() ? r.getChangedByName()
                : r.getChangedBy());
        m.put("reason", r.getReason());
        m.put("source", "Version " + r.getPackVersion() + " of the " + r.getPackName() + " config pack");
        return m;
    }

    /** What the gateway's checks found, for people: refusals first, each with a few words and what to do. */
    static List<Map<String, Object>> checks(List<PackValidator.Finding> found) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (PackValidator.Level level : PackValidator.Level.values()) {
            for (PackValidator.Finding f : found) {
                if (f.level() != level) {
                    continue;
                }
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("level", f.level().name());
                m.put("headline", f.headline());
                m.put("text", f.text());
                out.add(m);
            }
        }
        return out;
    }

    private static String what(String kind) {
        return switch (kind) {
            case IntentPackEventEntity.INSTALLED -> "Installed for review";
            case IntentPackEventEntity.APPROVED -> "Approved";
            case IntentPackEventEntity.SUSPENDED -> "Stopped deciding";
            case IntentPackEventEntity.RESUMED -> "Decides again";
            case IntentPackEventEntity.REMOVED -> "Removed with its pack";
            default -> "Changed";
        };
    }

    private static String iso(LocalDateTime at) {
        return at == null ? null : at.toInstant(ZoneOffset.UTC).toString();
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

    /** The version an approval was made from: exactly one strong tag, as the page gives it. */
    static Optional<Long> versionRead(String ifMatch) {
        if (ifMatch == null) {
            return Optional.empty();
        }
        var m = VERSION_TAG.matcher(ifMatch.trim());
        return m.matches() ? Optional.of(Long.parseLong(m.group(1))) : Optional.empty();
    }
}
