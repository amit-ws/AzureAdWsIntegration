package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits;
import com.ws.wsAgenticSecurityGateway.intent.limit.RequestLimits;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.service.WordingSamples;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;
import org.springframework.web.bind.annotation.PutMapping;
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
 *   <li>GET .../pack/items/{itemId}/history: an item's history, newest first;</li>
 *   <li>POST .../pack/kinds/{key}/match: whether two values are the same value of one of the door's kinds of value
 *       (build order step 61), drafts too; it changes nothing.</li>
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
    static final String RELOAD_BEFORE_EDIT = "Reload the config pack before changing a text's wording.";
    static final String RELOAD_BEFORE_LIMIT = "Reload the config pack before changing a limit.";
    static final String RELOAD_BEFORE_DROP = "Reload the config pack before dropping an edit.";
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

    private static final com.fasterxml.jackson.databind.ObjectMapper JSON = new com.fasterxml.jackson.databind.ObjectMapper();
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

    /** A text's wording as an admin edits it, and why (build order step 54). */
    public record WordingRequest(String text, String textOne, String reason) {
    }

    /**
     * A limit's new number, and why (build order step 62). The number is read as it was sent, so text, a fraction or a
     * number in quotes is refused rather than turned into a whole number.
     */
    public record LimitRequest(JsonNode value, String reason) {
    }

    /** A text's wording to preview. */
    public record PreviewRequest(String text, String textOne) {
    }

    /** Two values to try one of the door's kinds of value with (build order step 61). */
    public record MatchRequest(String first, String second) {
    }

    static final String BAD_MATCH = "Give two values to compare, each 1 to 200 characters on one line.";
    static final String NO_KIND = "This door's config pack has no kind of value by that name.";
    static final String READ_UNAVAILABLE = "The config pack can't be read right now. Try again shortly.";

    static final String BAD_WORDING = "Give the text and a reason of 10 to 500 characters.";
    static final String NOT_A_TEXT = "That item isn't a text people read, so it has no preview.";
    static final String BAD_LIMIT = "Give the limit as a whole number and a reason of 10 to 500 characters.";

    private final DoorRegistry doors;
    private final PackStore packs;
    private final IntentProperties properties;
    private final RequestLimits limits;

    public IntentPackController(DoorRegistry doors, PackStore packs) {
        this(doors, packs, new IntentProperties());
    }

    @org.springframework.beans.factory.annotation.Autowired
    public IntentPackController(DoorRegistry doors, PackStore packs, IntentProperties properties) {
        this.doors = doors;
        this.packs = packs;
        this.properties = properties;
        this.limits = new RequestLimits(packs, properties);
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

    /**
     * An admin edits a text's wording (build order step 54): a draft's at once, an approved text's as an edit that
     * waits for approval while the approved text keeps showing.
     */
    @PutMapping("/items/{itemId}/wording")
    public ResponseEntity<?> editWording(HttpServletRequest request, @PathVariable("doorId") UUID doorId,
                                         @PathVariable("itemId") UUID itemId,
                                         @RequestHeader(value = HttpHeaders.IF_MATCH, required = false) String ifMatch,
                                         @RequestHeader(value = "X-Request-Id", required = false) String requestId,
                                         @RequestBody(required = false) WordingRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        if (body == null || body.text() == null) {
            return error(HttpStatus.BAD_REQUEST, BAD_WORDING);
        }
        Optional<DoorRegistry.Door> door = doors.byId(admin.tenant(), doorId);
        if (door.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_DOOR);
        }
        Optional<Long> read = versionRead(ifMatch);
        if (read.isEmpty()) {
            return error(HttpStatus.PRECONDITION_REQUIRED, RELOAD_BEFORE_EDIT);
        }
        if (!door.get().active()) {
            return error(HttpStatus.CONFLICT, REMOVED_DOOR);
        }
        PackStore.Result r = packs.editWording(admin.tenant(), door.get().clientId(), itemId, read.get(), body.text(),
                body.textOne(), body.reason(), admin.sub(), admin.username(), requestId(requestId));
        return answer(admin.tenant(), door.get(), r, HttpStatus.OK);
    }

    /**
     * An admin sets a limit's number at this door (build order step 62), within the gateway's own: a draft's at once, an
     * approved limit's as an edit that waits for approval while the approved number keeps deciding.
     */
    @PutMapping("/items/{itemId}/limit")
    public ResponseEntity<?> editLimit(HttpServletRequest request, @PathVariable("doorId") UUID doorId,
                                       @PathVariable("itemId") UUID itemId,
                                       @RequestHeader(value = HttpHeaders.IF_MATCH, required = false) String ifMatch,
                                       @RequestHeader(value = "X-Request-Id", required = false) String requestId,
                                       @RequestBody(required = false) LimitRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Integer value = wholeNumber(body == null ? null : body.value());
        if (value == null) {
            return error(HttpStatus.BAD_REQUEST, BAD_LIMIT);
        }
        Optional<DoorRegistry.Door> door = doors.byId(admin.tenant(), doorId);
        if (door.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_DOOR);
        }
        Optional<Long> read = versionRead(ifMatch);
        if (read.isEmpty()) {
            return error(HttpStatus.PRECONDITION_REQUIRED, RELOAD_BEFORE_LIMIT);
        }
        if (!door.get().active()) {
            return error(HttpStatus.CONFLICT, REMOVED_DOOR);
        }
        PackStore.Result r = packs.editLimit(admin.tenant(), door.get().clientId(), itemId, read.get(), value,
                body.reason(), admin.sub(), admin.username(), requestId(requestId));
        return answer(admin.tenant(), door.get(), r, HttpStatus.OK);
    }

    /** An admin drops an edit that waits for approval; the approved text or number stays as it is. */
    @PostMapping("/items/{itemId}/drop-edit")
    public ResponseEntity<?> dropEdit(HttpServletRequest request, @PathVariable("doorId") UUID doorId,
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
            return error(HttpStatus.PRECONDITION_REQUIRED, RELOAD_BEFORE_DROP);
        }
        if (!door.get().active()) {
            return error(HttpStatus.CONFLICT, REMOVED_DOOR);
        }
        PackStore.Result r = packs.dropEdit(admin.tenant(), door.get().clientId(), itemId, read.get(),
                body == null ? null : body.reason(), admin.sub(), admin.username(), requestId(requestId));
        return answer(admin.tenant(), door.get(), r, HttpStatus.OK);
    }

    /** What an edit of a text would read like: the checks it gets when saved, and samples as people would read it. */
    @PostMapping("/items/{itemId}/preview")
    public ResponseEntity<?> preview(HttpServletRequest request, @PathVariable("doorId") UUID doorId,
                                     @PathVariable("itemId") UUID itemId,
                                     @RequestBody(required = false) PreviewRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Optional<DoorRegistry.Door> door = doors.byId(admin.tenant(), doorId);
        if (door.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_DOOR);
        }
        Optional<PackStore.Preview> p = packs.preview(admin.tenant(), door.get().clientId(), door.get().name(), itemId,
                body == null ? null : body.text(), body == null ? null : body.textOne(),
                limits.forDoor(admin.tenant(), door.get().clientId()).openRoom());
        if (p.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NOT_A_TEXT);
        }
        PackStore.WordingCheck c = p.get().check();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", c.ok());
        out.put("problems", c.problems());
        out.put("warnings", c.warnings());
        List<Map<String, Object>> samples = new ArrayList<>();
        for (WordingSamples.Sample x : p.get().samples()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("label", x.label());
            m.put("text", x.text());
            samples.add(m);
        }
        out.put("samples", samples);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(out);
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
        boolean limitItem = PackSection.LIMIT.name().equals(item.get().getSection());
        Map<String, String> kindTitles = limitItem ? kindTitles(packs.door(admin.tenant(), door.get().clientId()))
                : Map.of();
        for (IntentPackEventEntity e : packs.history(admin.tenant(), itemId, limit)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", e.getId());
            m.put("kind", e.getKind());
            m.put("what", limitItem && IntentPackEventEntity.EDITED.equals(e.getKind()) ? "Limit edited"
                    : what(e.getKind()));
            m.put("itemVersion", e.getItemVersion());
            m.put("by", IntentPackEventEntity.SYSTEM.equals(e.getActorKind()) ? "The gateway"
                    : (e.getActorName() != null && !e.getActorName().isBlank() ? e.getActorName() : e.getActor()));
            m.put("byGateway", IntentPackEventEntity.SYSTEM.equals(e.getActorKind()));
            m.put("reason", e.getReason());
            m.put("at", iso(e.getAt()));
            if (e.getBody() != null) {
                JsonNode b = readBody(e.getBody());
                if (limitItem) {
                    // A limit's number and unit as it was then (build order step 62).
                    m.put("value", b.path("value").isIntegralNumber() ? b.path("value").asInt() : null);
                    m.put("unit", b.path("unit").asText(null));
                    m.put("unitOne", PackSays.one(b.path("unit").asText(null), kindTitles));
                } else {
                    m.put("text", b.path("text").asText(null));
                    m.put("textOne", b.path("textOne").asText(null));
                }
            }
            entries.add(m);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("item", item.get().getTitle());
        body.put("entries", entries);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    /** A body that can't be read gets the same plain answer as one with bad values: a limit's, on the limit route. */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> unreadable(HttpMessageNotReadableException e, HttpServletRequest request) {
        String path = request == null ? null : request.getRequestURI();
        return error(HttpStatus.BAD_REQUEST, path != null && path.endsWith("/limit") ? BAD_LIMIT : BAD_BODY);
    }

    /**
     * A limit as a whole number, or null when it was sent as anything else (text, a fraction, a number in quotes,
     * nothing). A whole number too large to hold is outside every limit's range anyway, so it keeps its sign and the
     * range check refuses it with the range that is allowed.
     */
    static Integer wholeNumber(JsonNode n) {
        if (n == null || !n.isIntegralNumber()) {
            return null;
        }
        if (n.canConvertToInt()) {
            return n.intValue();
        }
        return n.bigIntegerValue().signum() > 0 ? Integer.MAX_VALUE : Integer.MIN_VALUE;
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
        Map<String, String> kindTitles = kindTitles(p);

        Map<String, Object> doorPart = new LinkedHashMap<>();
        doorPart.put("id", door.id());
        doorPart.put("app", door.clientId());
        doorPart.put("name", door.name());
        doorPart.put("active", door.active());
        doorPart.put("takesWords", door.takesWords());
        doorPart.put("timeZone", door.timeZoneShown()); // its dates and times are read there (build order step 61)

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
        out.put("editsWaiting", p.items().stream().filter(i -> i.row().hasProposal()).count());
        out.put("reads", reads(p));

        Map<String, List<String>> partsOf = PackStore.partsReadAs(p);
        List<Map<String, Object>> sections = new ArrayList<>();
        for (PackSection s : PackSection.values()) {
            List<Map<String, Object>> rows = new ArrayList<>();
            for (PackStore.ItemView i : p.items()) {
                if (i.section() == s) {
                    Map<String, Object> m = item(i, titles, kindTitles);
                    if (s == PackSection.KIND) {
                        kindOf(i, partsOf, m);
                    }
                    if (s == PackSection.ALIAS) {
                        aliasOf(i, m);
                    }
                    if (s == PackSection.LIMIT) {
                        m.put("limit", limitOf(i, kindTitles));
                    }
                    rows.add(m);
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
        out.put("limits", limitsAt(tenant, door, p));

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

    /**
     * A kind of value for the page (build order step 61): how two of its values compare, whether it can be told apart
     * in any text, and the parts of a request read as it. Left out when its body can't be read as a kind.
     */
    /** Build order step 78: an alias's kind, value and names for the page. Left out when its body can't be read. */
    static void aliasOf(PackStore.ItemView i, Map<String, Object> m) {
        try {
            com.ws.wsAgenticSecurityGateway.intent.kind.ValueAliases.Alias.of(
                    PackStore.MAPPER.readTree(i.row().getBody())).ifPresent(a -> {
                Map<String, Object> am = new LinkedHashMap<>();
                am.put("kind", a.kind());
                am.put("value", a.value());
                am.put("names", a.names());
                m.put("alias", am);
            });
        } catch (Exception e) {
            // Its checks say what is wrong with it.
        }
    }

    static void kindOf(PackStore.ItemView i, Map<String, List<String>> partsOf, Map<String, Object> m) {
        try {
            ValueKind k = PackKinds.kind(i.row().getItemKey(), i.row().getTitle(),
                    PackStore.MAPPER.readTree(i.row().getBody()));
            Map<String, Object> km = new LinkedHashMap<>();
            km.put("format", k.format() == ValueKind.Format.CODE ? "code" : k.format().wire());
            km.put("compares", k.compares());
            km.put("strong", k.strength() == ValueKind.Strength.STRONG);
            km.put("strengthText", k.strengthText());
            km.put("zoned", k.format().zoned());
            km.put("reads", partsOf.getOrDefault(i.row().getItemKey(), List.of()));
            m.put("kind", km);
        } catch (Exception e) {
            // Its checks say what is wrong with it.
        }
    }

    /**
     * Whether two values are the same value of one of the door's kinds of value (build order step 61): each value, if
     * it is one of the kind, and how it reads; then whether they match, in one plain sentence. Works on a kind not
     * approved yet, so an admin can try it first. Dates and times are read in the door's time zone. Changes nothing.
     */
    @PostMapping("/kinds/{key}/match")
    public ResponseEntity<?> match(HttpServletRequest request, @PathVariable("doorId") UUID doorId,
                                   @PathVariable("key") String key, @RequestBody(required = false) MatchRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Optional<DoorRegistry.Door> door = doors.byId(admin.tenant(), doorId);
        if (door.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_DOOR);
        }
        if (body == null || !oneLine(body.first()) || !oneLine(body.second())) {
            return error(HttpStatus.BAD_REQUEST, BAD_MATCH);
        }
        Optional<ValueKind> kind;
        try {
            kind = packs.kindToTry(admin.tenant(), door.get().clientId(), key);
        } catch (RuntimeException e) {
            log.warn("Config pack of a door in tenant {} couldn't be read ({})", admin.tenant(),
                    e.getClass().getSimpleName());
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header(HttpHeaders.RETRY_AFTER, "5")
                    .cacheControl(CacheControl.noStore()).body(Map.of("error", READ_UNAVAILABLE));
        }
        if (kind.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, NO_KIND);
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(matched(kind.get(), door.get(), body.first(), body.second()));
    }

    static Map<String, Object> matched(ValueKind k, DoorRegistry.Door door, String first, String second) {
        java.time.ZoneId zone = door.zone();
        Optional<ValueKind.Read> a = k.read(first, zone);
        Optional<ValueKind.Read> b = k.read(second, zone);
        boolean same = a.isPresent() && b.isPresent() && a.get().key().equals(b.get().key());
        String title = "\"" + k.title() + "\"";
        String sentence;
        if (same) {
            sentence = "They match: both read as " + readsAs(k, a.get()) + ".";
        } else if (a.isPresent() && b.isPresent()) {
            sentence = "They don't match: the first reads as " + readsAs(k, a.get()) + " and the second as "
                    + readsAs(k, b.get()) + ".";
        } else if (a.isEmpty() && b.isEmpty()) {
            sentence = "Neither is a value of " + title + ", so they don't match: a value that isn't one matches "
                    + "nothing.";
        } else {
            sentence = "They don't match: the " + (a.isEmpty() ? "first" : "second") + " isn't a value of " + title
                    + ".";
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", k.title());
        out.put("first", compared(k, first, a));
        out.put("second", compared(k, second, b));
        out.put("match", same);
        out.put("sentence", sentence);
        if (k.format().zoned()) {
            out.put("timeZone", door.timeZoneShown());
        }
        return out;
    }

    private static Map<String, Object> compared(ValueKind k, String value, Optional<ValueKind.Read> read) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("value", value);
        m.put("valid", read.isPresent());
        m.put("readsAs", read.map(r -> readsAs(k, r)).orElse(null));
        return m;
    }

    /**
     * How a value reads, for an admin: a code or an email address as the gateway compares it (capitals and small letters
     * the same), anything else as it is shown.
     */
    private static String readsAs(ValueKind k, ValueKind.Read r) {
        return k.format() == ValueKind.Format.CODE || k.format() == ValueKind.Format.EMAIL ? r.key() : r.shown();
    }

    private static boolean oneLine(String v) {
        return v != null && !v.isBlank() && v.length() <= ValueKind.MAX_VALUE && v.indexOf('\n') < 0
                && v.indexOf('\r') < 0;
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

    private Map<String, Object> item(PackStore.ItemView i, Map<String, String> titles, Map<String, String> kindTitles) {
        IntentPackItemEntity r = i.row();
        Map<String, Object> wording = wordingOf(i);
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
        m.put("says", PackSays.lines(i.section(), r.getBody(), titles, kindTitles));
        List<Map<String, Object>> needs = new ArrayList<>();
        for (PackStore.NeedView n : i.needs()) {
            Map<String, Object> nm = new LinkedHashMap<>();
            nm.put("name", n.name());
            nm.put("state", n.state());
            nm.put("decides", n.decides());
            needs.add(nm);
        }
        m.put("needs", needs);
        m.put("canApprove", i.canApprove() || r.hasProposal());
        if (i.causeText() != null) {
            m.put("why", i.causeText());
        }
        m.put("checks", checks(i.checks()));
        if (!i.dependsOn().isEmpty()) {
            // The approval items and kinds of value it decides with, so the page can tell what approving several
            // takes along with it (build order step 61).
            m.put("dependsOn", i.dependsOn());
        }
        if (i.waitsFor() != null) {
            m.put("waitsFor", i.waitsFor());
            m.put("waitsForKey", i.waitsForKey()); // approving several approves that approval item or kind first
            m.put("waitsForSection", i.waitsForSection() == null ? null : i.waitsForSection().name());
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
        if (wording != null) {
            m.put("wording", wording);
        }
        return m;
    }

    /** Each limit's name where the door's pack doesn't set it, and what it does (build order step 62). */
    static final Map<String, String[]> LIMIT_WORDS = Map.of(
            DoorLimits.NAMED_MOST, new String[]{"Values one request may name",
                    "A request naming more is read with the safe defaults."},
            DoorLimits.OPEN_ROOM, new String[]{"Values one request may ask the person to add",
                    "A step that reads values the request doesn't name asks the person whether to add them; one "
                            + "request may ask about at most this many."},
            DoorLimits.CALLS_PER_VALUE, new String[]{"Calls for each value a request names",
                    "Each value the person names allows this many calls, up to the most in one request."},
            DoorLimits.CALLS_PER_REQUEST, new String[]{"Calls in one request",
                    "After this many calls the person is asked whether to continue."},
            DoorLimits.READ_LIFETIME, new String[]{"How long a request that only reads lasts",
                    "A request that only reads ends after this long."},
            DoorLimits.CHANGE_LIFETIME, new String[]{"How long a request that may change or send something lasts",
                    "A request that may change or send something ends after this long."},
            DoorLimits.READ_SECONDS, new String[]{"How long the request reader may take on one message",
                    "A message the reader hasn't read in this time is read with the safe defaults."},
            DoorLimits.READ_TOKENS, new String[]{"How much the request reader may write for one message",
                    "An answer that needs more doesn't fit, and the message is read with the safe defaults."});

    /**
     * Every request limit at this door as it applies now (build order step 62): the door's pack's, when approved and in
     * force, never above the gateway's own (its ceiling), and else the gateway's own; with the item to edit it, if the
     * pack has one.
     */
    private List<Map<String, Object>> limitsAt(String tenant, DoorRegistry.Door door, PackStore.DoorPack p) {
        DoorLimits applied = limits.forDoor(tenant, door.clientId());
        Map<String, String> kindTitles = kindTitles(p);
        List<Map<String, Object>> out = new ArrayList<>();
        for (DoorLimits.Applied a : applied.all()) {
            PackStore.ItemView item = p.items().stream().filter(i -> i.section() == PackSection.LIMIT
                    && a.key().equals(i.row().getItemKey())).findFirst().orElse(null);
            String[] words = LIMIT_WORDS.get(a.key());
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("key", a.key());
            m.put("title", item != null ? item.row().getTitle() : words[0]);
            m.put("about", words[1]);
            m.put("value", a.value());
            String unit = unitShown(a.key(), item);
            m.put("unit", unit);
            m.put("unitOne", PackSays.one(unit, kindTitles));
            m.put("from", a.fromPack() ? "pack" : "gateway");
            m.put("ceiling", a.ceiling());
            m.put("itemId", item != null ? item.row().getId() : null);
            out.add(m);
        }
        return out;
    }

    /**
     * The titles of the door's kinds by the plural they are counted in (build order step 62), for the word for one of a
     * limit's unit: a limit of 1 reads "1 flight".
     */
    static Map<String, String> kindTitles(PackStore.DoorPack p) {
        Map<String, String> out = new LinkedHashMap<>();
        for (PackStore.ItemView i : p.items()) {
            if (i.section() == PackSection.KIND) {
                String plural = readBody(i.row().getBody()).path("plural").asText(null);
                if (plural != null && !plural.isBlank()) {
                    out.putIfAbsent(plural, i.row().getTitle());
                }
            }
        }
        return out;
    }

    /** What a limit counts in, for the page: its item's unit, or a plain word when the pack doesn't set it. */
    private static String unitShown(String key, PackStore.ItemView item) {
        if (item != null) {
            String u = readBody(item.row().getBody()).path("unit").asText(null);
            if (u != null && !u.isBlank()) {
                return u;
            }
        }
        DoorLimits.Unit unit = DoorLimits.unitOf(key);
        if (unit == null) {
            return "minutes";
        }
        return switch (unit) {
            case VALUES -> "values";
            case CALLS -> "calls";
            case MINUTES -> "minutes";
            case SECONDS -> "seconds";
            case TOKENS -> "tokens";
        };
    }

    /**
     * A limit item for the page (build order step 62): its number and unit (in force, or the draft's), the most the
     * gateway allows, the pack's own number, whether it was edited, and an edit waiting for approval.
     */
    Map<String, Object> limitOf(PackStore.ItemView i, Map<String, String> kindTitles) {
        IntentPackItemEntity r = i.row();
        JsonNode body = readBody(r.getBody());
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("value", body.path("value").isIntegralNumber() ? body.path("value").asInt() : null);
        m.put("unit", body.path("unit").asText(null));
        m.put("unitOne", PackSays.one(body.path("unit").asText(null), kindTitles));
        m.put("ceiling", packs.ceilingOf(r.getItemKey()));
        String shipped = packs.shippedBody(r);
        JsonNode pack = shipped != null ? readBody(shipped) : null;
        m.put("packValue", pack != null && pack.path("value").isIntegralNumber() ? pack.path("value").asInt() : null);
        m.put("edited", shipped != null && !shipped.equals(r.getBody()));
        if (r.hasProposal()) {
            JsonNode edit = readBody(r.getProposedBody());
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("value", edit.path("value").isIntegralNumber() ? edit.path("value").asInt() : null);
            e.put("by", r.getProposedByName() != null && !r.getProposedByName().isBlank() ? r.getProposedByName()
                    : r.getProposedBy());
            e.put("at", iso(r.getProposedAt()));
            e.put("reason", r.getProposedReason());
            m.put("edit", e);
        } else {
            m.put("edit", null);
        }
        return m;
    }

    /**
     * A text's wording for the page (build order step 54): the wording it has (in force, or the draft's), the pack's
     * own, whether it was edited, an edit waiting for approval, the values the gateway fills in and where people read
     * it. Null for an item that isn't a text people read.
     */
    Map<String, Object> wordingOf(PackStore.ItemView i) {
        IntentPackItemEntity r = i.row();
        if (i.section() != PackSection.WORDING) {
            return null;
        }
        Optional<WordingKey> key = WordingKey.of(r.getItemKey());
        if (key.isEmpty()) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        JsonNode body = readBody(r.getBody());
        m.put("text", body.path("text").asText(null));
        m.put("textOne", body.path("textOne").asText(null));
        String shipped = packs.shippedBody(r);
        JsonNode pack = shipped != null ? readBody(shipped) : null;
        m.put("packText", pack != null ? pack.path("text").asText(null) : null);
        m.put("packTextOne", pack != null ? pack.path("textOne").asText(null) : null);
        m.put("edited", shipped != null && !shipped.equals(r.getBody()));
        m.put("forOne", key.get().one());
        m.put("where", key.get().where());
        List<Map<String, Object>> fills = new ArrayList<>();
        for (String f : new java.util.TreeSet<>(key.get().allowedFills())) {
            Map<String, Object> fm = new LinkedHashMap<>();
            fm.put("name", "{" + f + "}");
            fm.put("meaning", WordingKey.meaningOf(f));
            fm.put("own", key.get().fills().contains(f));
            fills.add(fm);
        }
        m.put("fills", fills);
        if (r.hasProposal()) {
            JsonNode edit = readBody(r.getProposedBody());
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("text", edit.path("text").asText(null));
            e.put("textOne", edit.path("textOne").asText(null));
            e.put("by", r.getProposedByName() != null && !r.getProposedByName().isBlank() ? r.getProposedByName()
                    : r.getProposedBy());
            e.put("at", iso(r.getProposedAt()));
            e.put("reason", r.getProposedReason());
            m.put("edit", e);
        } else {
            m.put("edit", null);
        }
        return m;
    }

    private static JsonNode readBody(String json) {
        try {
            JsonNode n = JSON.readTree(json);
            return n != null ? n : JSON.createObjectNode();
        } catch (Exception e) {
            return JSON.createObjectNode();
        }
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
            case IntentPackEventEntity.EDITED -> "Wording edited";
            case IntentPackEventEntity.EDIT_DROPPED -> "Waiting edit dropped";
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
