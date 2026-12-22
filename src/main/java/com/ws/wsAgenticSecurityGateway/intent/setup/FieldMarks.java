package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Review;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Status;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Build order step 96 (M17): the Relations page and the fields admins mark as written by the system. The page shows,
 * for each tool whose answer shape the gateway can check, the fields of that shape with the kind of value each carries
 * (drafted by {@link RelationDrafter} from the kinds the config packs have in force), and for each kind where its
 * values come from and which tools take them. Every field counts as written by the customer, who can put anything in
 * it.
 *
 * <p>Marking a field as written by the system loosens what the gateway may trust (record numbers in it can later tie a
 * step to the request, build order step 97), so it waits for a second admin in the same inbox as label loosenings and
 * the agent and server marks (build order steps 38 and 39): the admin who asked can't approve it, it is checked again
 * when approved, and it expires after {@link IntentPendingChangeEntity#WAIT_DAYS} days. Taking a mark away tightens, so
 * one admin does it, at once. A mark is bound to the answer shape its tool declared when it was asked for: a tool whose
 * shape changed isn't marked until two admins mark it again. When anything here can't be read, no field counts as
 * written by the system (the stricter answer).
 */
@Slf4j
@Service
public class FieldMarks {

    static final String MCP = "MCP";
    static final String TOOL = "TOOL";
    /** The mark as the API and the inbox name it. */
    public static final String SYSTEM_FIELD_WORD = "system-field";

    static final String NO_SERVER = "The gateway doesn't know a server of that name here.";
    static final String NO_TOOL = "The gateway doesn't keep an answer shape for that tool here.";
    static final String NOT_CHECKABLE = "The gateway can't check this tool's answers against their shape, so none of "
            + "its fields can count as written by the system.";
    static final String NO_FIELD = "That field isn't in the answer shape the tool declares now. Reload the page.";
    static final String ALREADY = "This field is already marked as written by the system, for the shape its tool "
            + "declares now.";
    static final String MARK_WAITING = "A mark for this field already waits for a second admin, asked by %s. Withdraw "
            + "it, or wait for the decision.";
    static final String WAITS = "Marking a field as written by the system lets the gateway trust the record numbers in "
            + "it, so a second admin must approve it. Until then nothing changes.";
    static final String SHAPE_CHANGED = "The tool's answer shape changed since the mark was asked for.";
    static final String GONE = "The tool isn't kept here any more, or its field is gone.";
    static final String MARKED_MEANWHILE = "It was marked meanwhile.";
    static final String NO_SUCH_MARK = "There is no such mark.";
    static final String NOT_ACTIVE = "This mark was already taken away.";
    static final String BAD_REMOVE_REASON = "Keep the reason to 500 characters, in plain text.";
    static final String SET_AGAIN = "Marked again for the shape its tool declares now.";

    /** The roles of a tool's inputs that name a record or who it goes to, by the name the door's kinds use. */
    private static final Map<LabelRole, String> TAKING_ROLES = Map.of(LabelRole.TARGET, DoorKinds.TARGET,
            LabelRole.RECIPIENT, DoorKinds.RECIPIENT, LabelRole.NEW_VALUE, DoorKinds.NEW_VALUE, LabelRole.AUDIENCE,
            DoorKinds.AUDIENCE);

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() {
    };

    private final IntentFieldMarkRepository marks;
    private final IntentPendingChangeRepository changes;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final IntentCapabilityDefinitionRepository definitions;
    private final TransactionTemplate tx;
    private LabelStore labels;
    private DoorRegistry doors;
    private ValueKinds kinds;

    public FieldMarks(IntentFieldMarkRepository marks, IntentPendingChangeRepository changes,
                      IntentCapabilitySnapshotRepository snapshots, IntentCapabilityDefinitionRepository definitions,
                      PlatformTransactionManager transactions) {
        this.marks = marks;
        this.changes = changes;
        this.snapshots = snapshots;
        this.definitions = definitions;
        this.tx = transactions == null ? null : new TransactionTemplate(transactions);
    }

    /** The labels, doors and kinds the page reads; without them it drafts no kinds and names no tool that takes one. */
    @Autowired(required = false)
    void setSources(LabelStore labels, DoorRegistry doors, ValueKinds kinds) {
        this.labels = labels;
        this.doors = doors;
        this.kinds = kinds;
    }

    // ── The tools' answer shapes ────────────────────────────────────────────────────────────────────────────────

    /** A tool's answer shape as its current version declares it, with the digest a mark is bound to. */
    record Shape(String owner, String tool, JsonNode schema, String s256) {
    }

    /** The answer shapes the current versions of one server's tools declare, by tool, in name order. */
    Map<String, Shape> shapes(String tenant, String owner) {
        Map<UUID, IntentCapabilitySnapshotEntity> rows = new LinkedHashMap<>();
        for (IntentCapabilitySnapshotEntity s : snapshots.findByWsTenantNameAndProtocolAndOwnerName(tenant, MCP,
                owner)) {
            if (TOOL.equals(s.getKind()) && !"REMOVED".equals(s.getStatus())) {
                rows.put(s.getId(), s);
            }
        }
        Map<String, Shape> out = new TreeMap<>();
        for (IntentCapabilityDefinitionEntity d : definitions.findCurrentForOwner(tenant, MCP, owner)) {
            IntentCapabilitySnapshotEntity s = rows.get(d.getSnapshotId());
            if (s == null || d.getDefinitionText() == null) {
                continue;
            }
            try {
                JsonNode out0 = JSON.readTree(d.getDefinitionText()).get("outputSchema");
                if (out0 != null && out0.isObject()) {
                    out.put(s.getUpstreamKey(), new Shape(owner, s.getUpstreamKey(), out0,
                            PinScopedSchemaValidator.digest(JSON.convertValue(out0, MAP))));
                }
            } catch (JsonProcessingException | IllegalArgumentException e) {
                log.debug("A kept definition of '{}' on '{}' couldn't be read", s.getUpstreamKey(), owner);
            }
        }
        return out;
    }

    private Optional<Shape> shapeNow(String tenant, String owner, String tool) {
        return Optional.ofNullable(shapes(tenant, owner).get(tool));
    }

    private List<String> servers(String tenant) {
        List<String> out = new ArrayList<>();
        for (Object[] r : snapshots.ownersNotRemoved(tenant)) {
            if (MCP.equals(r[0]) && r[1] instanceof String owner && !out.contains(owner)) {
                out.add(owner);
            }
        }
        out.sort(String::compareTo);
        return out;
    }

    // ── Reading ─────────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * Whether two admins marked this field of the tool's answer as written by the system, for the shape the tool
     * declares now. False when it isn't, and when anything can't be read. Never throws.
     */
    public boolean systemWritten(String tenant, String owner, String tool, String path) {
        return path != null && systemWrittenFields(tenant, owner, tool, null).contains(path);
    }

    /**
     * Build order step 97: the digest of an answer shape as the marks keep it, from the shape's JSON text; null for
     * text that isn't one JSON object.
     */
    public static String shapeS256(String schemaJson) {
        if (schemaJson == null || schemaJson.isBlank()) {
            return null;
        }
        try {
            JsonNode node = JSON.readTree(schemaJson);
            return node != null && node.isObject() ? PinScopedSchemaValidator.digest(JSON.convertValue(node, MAP))
                    : null;
        } catch (JsonProcessingException | IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Build order step 97: the fields of one tool's answer that two admins marked as written by the system, for the
     * shape the tool declares now, read once for a whole answer. Empty when there are none, when anything can't be
     * read, and when the shape an answer was checked against isn't that one. Never throws.
     *
     * @param checkedS256 the digest of the shape the answer was checked against, or null to take the shape kept now
     */
    public java.util.Set<String> systemWrittenFields(String tenant, String owner, String tool, String checkedS256) {
        if (tenant == null || owner == null || tool == null) {
            return java.util.Set.of();
        }
        try {
            Optional<Shape> shape = shapeNow(tenant, owner, tool);
            if (shape.isEmpty() || (checkedS256 != null && !checkedS256.equals(shape.get().s256()))) {
                return java.util.Set.of();
            }
            java.util.Set<String> out = new java.util.LinkedHashSet<>();
            for (IntentFieldMarkEntity m : marks.findByWsTenantNameAndStatus(tenant, IntentFieldMarkEntity.ACTIVE)) {
                if (MCP.equals(m.getProtocol()) && owner.equals(m.getOwnerName()) && tool.equals(m.getToolKey())
                        && m.getFieldPath() != null && shape.get().s256().equals(m.getShapeS256())) {
                    out.add(m.getFieldPath());
                }
            }
            return java.util.Set.copyOf(out);
        } catch (RuntimeException e) {
            log.warn("Field marks of tenant '{}' couldn't be read ({}); no field counts as written by the system",
                    tenant, e.getClass().getSimpleName());
            return java.util.Set.of();
        }
    }

    /** Every kind in force at any of the tenant's doors, by key (the default door's first). */
    private Map<String, ValueKind> kindsInForce(String tenant) {
        Map<String, ValueKind> out = new LinkedHashMap<>();
        for (DoorKinds k : doorKinds(tenant)) {
            k.byKey().forEach(out::putIfAbsent);
        }
        return out;
    }

    private List<DoorKinds> doorKinds(String tenant) {
        List<DoorKinds> out = new ArrayList<>();
        if (doors == null || kinds == null) {
            return out;
        }
        for (DoorRegistry.Door d : doors.doors(tenant)) {
            out.add(kinds.forDoor(tenant, d.clientId()));
        }
        return out;
    }

    /**
     * The Relations page: each server's tools whose answer shape lists fields, each field with the kind of value it
     * carries and who writes it, and for each kind where its values come from and which tools take them.
     */
    public Review relations(String tenant, String actorSub, Instant now) {
        Map<String, ValueKind> inForce = kindsInForce(tenant);
        List<IntentFieldMarkEntity> active = marks.findByWsTenantNameAndStatus(tenant, IntentFieldMarkEntity.ACTIVE);
        LocalDateTime at = utc(now);
        // one past its time is marked expired when the inbox is read
        List<IntentPendingChangeEntity> waiting = changes.findByWsTenantNameAndStatusOrderByRequestedAtDesc(tenant,
                IntentPendingChangeEntity.WAITING, PageRequest.of(0, SetupReviewService.MAX_CHANGES)).stream()
                .filter(c -> isFieldMark(c) && c.getExpiresAt().isAfter(at)).toList();
        Map<String, Map<String, Object>> byKind = new LinkedHashMap<>();
        List<Map<String, Object>> serverRows = new ArrayList<>();
        int withoutFields = 0;
        int notCheckable = 0;
        for (String owner : servers(tenant)) {
            List<Map<String, Object>> toolRows = new ArrayList<>();
            for (Shape shape : shapes(tenant, owner).values()) {
                RelationDrafter.Fields fields = RelationDrafter.fields(shape.schema());
                if (fields == null) {
                    notCheckable++;
                    continue;
                }
                if (fields.fields().isEmpty()) {
                    withoutFields++;
                    continue;
                }
                List<Map<String, Object>> fieldRows = new ArrayList<>();
                for (RelationDrafter.Field f : fields.fields()) {
                    Map<String, Object> row = fieldRow(tenant, shape, f, inForce, active, waiting, actorSub);
                    fieldRows.add(row);
                    if (row.get("kind") instanceof String key) {
                        from(byKind, key, inForce.get(key)).add(Map.of("owner", owner, "tool", shape.tool(),
                                "path", f.path(), "writer", row.get("writer")));
                    }
                }
                Map<String, Object> t = new LinkedHashMap<>();
                t.put("tool", shape.tool());
                t.put("fields", fieldRows);
                t.put("more", fields.more());
                toolRows.add(t);
            }
            if (!toolRows.isEmpty()) {
                Map<String, Object> s = new LinkedHashMap<>();
                s.put("owner", owner);
                s.put("protocol", MCP);
                s.put("tools", toolRows);
                serverRows.add(s);
            }
        }
        takers(tenant, byKind);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("servers", serverRows);
        body.put("relations", new ArrayList<>(byKind.values()));
        body.put("kindsInForce", inForce.size());
        body.put("toolsWithoutFields", withoutFields);
        body.put("toolsNotCheckable", notCheckable);
        body.put("waitDays", IntentPendingChangeEntity.WAIT_DAYS);
        return Review.done(body);
    }

    private Map<String, Object> fieldRow(String tenant, Shape shape, RelationDrafter.Field f,
                                         Map<String, ValueKind> inForce, List<IntentFieldMarkEntity> active,
                                         List<IntentPendingChangeEntity> waiting, String actorSub) {
        RelationDrafter.Match match = RelationDrafter.match(f, inForce.values());
        IntentFieldMarkEntity mark = active.stream().filter(m -> MCP.equals(m.getProtocol())
                && shape.owner().equals(m.getOwnerName()) && shape.tool().equals(m.getToolKey())
                && f.path().equals(m.getFieldPath())).findFirst().orElse(null);
        boolean system = mark != null && shape.s256().equals(mark.getShapeS256());
        UUID subject = subjectOf(MCP, shape.owner(), shape.tool(), f.path());
        IntentPendingChangeEntity w = waiting.stream().filter(c -> subject.equals(c.getSubjectId())).findFirst()
                .orElse(null);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("path", f.path());
        m.put("type", f.type());
        m.put("format", f.format());
        m.put("kind", match == null ? null : match.kind().key());
        m.put("kindTitle", match == null ? null : match.kind().title());
        m.put("basis", match == null ? null : match.basis());
        m.put("writer", system ? "system" : "customer");
        m.put("state", system ? "marked" : w != null ? "waiting" : mark != null ? "marked-for-older-shape"
                : "not-marked");
        m.put("mark", mark == null ? null : markView(mark));
        if (w != null) {
            Map<String, Object> wv = new LinkedHashMap<>();
            wv.put("changeId", w.getId().toString());
            wv.put("requestedBy", w.getRequestedBy());
            wv.put("requestedAt", w.getRequestedAt().toString() + "Z");
            wv.put("expiresAt", w.getExpiresAt().toString() + "Z");
            wv.put("mine", w.getRequestedBySub() != null && w.getRequestedBySub().equals(actorSub));
            m.put("waiting", wv);
        } else {
            m.put("waiting", null);
        }
        return m;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> from(Map<String, Map<String, Object>> byKind, String key,
                                                  ValueKind kind) {
        return (List<Map<String, Object>>) byKind.computeIfAbsent(key, k -> {
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("kind", key);
            r.put("title", kind == null ? key : kind.title());
            r.put("from", new ArrayList<Map<String, Object>>());
            r.put("to", new ArrayList<Map<String, Object>>());
            return r;
        }).get("from");
    }

    /**
     * For each kind with fields, the tools whose approved label names an input that takes it: an input a door reads as
     * that kind, by its role (what a step is about, who it goes to, a new value, a group to tell).
     */
    @SuppressWarnings("unchecked")
    private void takers(String tenant, Map<String, Map<String, Object>> byKind) {
        if (byKind.isEmpty() || labels == null) {
            return;
        }
        List<DoorKinds> perDoor = doorKinds(tenant);
        for (StoredLabel s : labels.all(tenant)) {
            if (s.status() == null || !s.status().applies() || s.label() == null || !MCP.equals(s.protocol())
                    || s.owner() == null || s.key() == null) {
                continue;
            }
            for (Map.Entry<String, String> in : taking(s.label()).entrySet()) {
                for (DoorKinds door : perDoor) {
                    ValueKind k = door.byRole().get(in.getValue());
                    Map<String, Object> r = k == null ? null : byKind.get(k.key());
                    if (r == null) {
                        continue;
                    }
                    List<Map<String, Object>> to = (List<Map<String, Object>>) r.get("to");
                    Map<String, Object> t = Map.of("owner", s.owner(), "tool", s.key(), "input", in.getKey(),
                            "role", in.getValue());
                    if (!to.contains(t)) {
                        to.add(t);
                    }
                }
            }
        }
    }

    /** A label's inputs that name a record or who it goes to, by the role name the door's kinds use. */
    static Map<String, String> taking(ToolLabel label) {
        Map<String, String> out = new TreeMap<>();
        if (label.targetArg() != null && !label.targetArg().isBlank()) {
            out.put(label.targetArg(), DoorKinds.TARGET);
        }
        if (label.recipientArg() != null && !label.recipientArg().isBlank()) {
            out.put(label.recipientArg(), DoorKinds.RECIPIENT);
        }
        TAKING_ROLES.forEach((role, name) -> label.inputsWith(role).forEach(i -> out.putIfAbsent(i, name)));
        return out;
    }

    // ── Asking for a mark ───────────────────────────────────────────────────────────────────────────────────────

    /** The fixed id a waiting change for one field's mark is kept under: one waits per field. */
    public static UUID subjectOf(String protocol, String owner, String tool, String path) {
        return UUID.nameUUIDFromBytes(("intent-field-mark\u0000" + protocol + '\u0000' + owner + '\u0000' + tool
                + '\u0000' + path).getBytes(StandardCharsets.UTF_8));
    }

    /** Whether a waiting change marks a field as written by the system. */
    public static boolean isFieldMark(IntentPendingChangeEntity c) {
        return c != null && IntentPendingChangeEntity.MARK_SYSTEM_FIELD.equals(c.getKind());
    }

    /**
     * One admin asks to mark a field of a tool's answer as written by the system: it waits for a second admin, bound to
     * the answer shape the tool declares now. Nothing changes until then.
     */
    public Review ask(String tenant, String owner, String tool, String path, String reason, String actor,
                      String actorSub, Instant now) {
        String why = reason == null ? null : reason.strip();
        if (why == null || !SetupReviewService.validReason(why)) {
            return Review.refused(Status.BAD_REQUEST, SetupReviewService.BAD_REASON);
        }
        String server = owner == null ? null : owner.strip();
        if (server == null || server.isEmpty() || !servers(tenant).contains(server)) {
            return Review.refused(Status.NOT_FOUND, NO_SERVER);
        }
        Optional<Shape> shape = tool == null ? Optional.empty() : shapeNow(tenant, server, tool.strip());
        if (shape.isEmpty()) {
            return Review.refused(Status.NOT_FOUND, NO_TOOL);
        }
        RelationDrafter.Fields fields = RelationDrafter.fields(shape.get().schema());
        if (fields == null) {
            return Review.refused(Status.CONFLICT, NOT_CHECKABLE);
        }
        String field = path == null ? null : path.strip();
        if (field == null || fields.fields().stream().noneMatch(f -> f.path().equals(field))) {
            return Review.refused(Status.NOT_FOUND, NO_FIELD);
        }
        Shape s = shape.get();
        UUID subject = subjectOf(MCP, server, s.tool(), field);
        try {
            return inTx(() -> {
                Optional<IntentFieldMarkEntity> held = marks.lockActive(tenant, MCP, server, s.tool(), field);
                if (held.isPresent() && s.s256().equals(held.get().getShapeS256())) {
                    return Review.refused(Status.CONFLICT, ALREADY);
                }
                Optional<IntentPendingChangeEntity> w = changes.findFirstByWsTenantNameAndKindAndSubjectIdAndStatus(
                        tenant, IntentPendingChangeEntity.MARK_SYSTEM_FIELD, subject,
                        IntentPendingChangeEntity.WAITING);
                if (w.isPresent()) {
                    return Review.refused(Status.CONFLICT, String.format(MARK_WAITING, w.get().getRequestedBy()));
                }
                LocalDateTime at = utc(now);
                Map<String, Object> request = new LinkedHashMap<>();
                request.put("protocol", MCP);
                request.put("owner", server);
                request.put("tool", s.tool());
                request.put("path", field);
                request.put("shapeS256", s.s256());
                request.put("reason", why);
                IntentPendingChangeEntity c = IntentPendingChangeEntity.builder()
                        .id(UUID.randomUUID())
                        .wsTenantName(tenant)
                        .kind(IntentPendingChangeEntity.MARK_SYSTEM_FIELD)
                        .subjectId(subject)
                        .requestJson(json(request))
                        .summaryJson(json(summary(server, s.tool(), field)))
                        .status(IntentPendingChangeEntity.WAITING)
                        .waitingSlot(1)
                        .requestedBy(actor)
                        .requestedBySub(actorSub)
                        .reason(why)
                        .requestedAt(at)
                        .expiresAt(at.plusDays(IntentPendingChangeEntity.WAIT_DAYS))
                        .build();
                changes.saveAndFlush(c);
                log.info("An admin asked to mark field '{}' of tool '{}' on '{}' as written by the system; it waits "
                        + "for a second admin", field, s.tool(), server);
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("waiting", SetupReviewService.brief(c));
                body.put("change", SetupReviewService.view(c));
                return Review.waiting(WAITS, body);
            });
        } catch (DataIntegrityViolationException e) {
            return Review.refused(Status.CONFLICT, String.format(MARK_WAITING, "another admin"));
        }
    }

    /** What the second admin is asked to approve, in plain words. */
    static Map<String, Object> summary(String owner, String tool, String path) {
        Map<String, Object> mark = new LinkedHashMap<>();
        mark.put("kind", SYSTEM_FIELD_WORD);
        mark.put("protocol", MCP);
        mark.put("owner", owner);
        mark.put("tool", tool);
        mark.put("path", path);
        mark.put("what", "field");
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("mark", mark);
        m.put("title", "Mark the field '" + path + "' of '" + tool + "' as written by the system");
        m.put("effect", "The gateway then trusts the record numbers in this field of the tool's answers, for the "
                + "answer shape it declares now: the customer can't write them. Any admin can take the mark away at "
                + "once.");
        m.put("secondAdminText", WAITS);
        return m;
    }

    // ── A second admin's decision (inside the inbox's transaction) ──────────────────────────────────────────────

    /** What the change asked for. */
    record Asked(String protocol, String owner, String tool, String path, String shapeS256, String reason) {
    }

    static Asked asked(IntentPendingChangeEntity c) {
        try {
            Map<String, Object> m = JSON.readValue(c.getRequestJson(), MAP);
            return new Asked((String) m.get("protocol"), (String) m.get("owner"), (String) m.get("tool"),
                    (String) m.get("path"), (String) m.get("shapeS256"), (String) m.get("reason"));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("A waiting change can't be read back", e);
        }
    }

    /**
     * Why a waiting field mark no longer applies as it was asked, in the words a second admin reads, or empty when it
     * still does: the tool or its field is gone, its answer shape changed, or it was marked meanwhile.
     */
    Optional<String> moved(IntentPendingChangeEntity c) {
        Asked a = asked(c);
        Optional<Shape> shape = shapeNow(c.getWsTenantName(), a.owner(), a.tool());
        RelationDrafter.Fields fields = shape.map(s -> RelationDrafter.fields(s.schema())).orElse(null);
        if (fields == null || fields.fields().stream().noneMatch(f -> f.path().equals(a.path()))) {
            return Optional.of(GONE);
        }
        if (!shape.get().s256().equals(a.shapeS256())) {
            return Optional.of(SHAPE_CHANGED);
        }
        boolean marked = marks.findByWsTenantNameAndStatus(c.getWsTenantName(), IntentFieldMarkEntity.ACTIVE)
                .stream().anyMatch(m -> a.protocol().equals(m.getProtocol()) && a.owner().equals(m.getOwnerName())
                        && a.tool().equals(m.getToolKey()) && a.path().equals(m.getFieldPath())
                        && a.shapeS256().equals(m.getShapeS256()));
        return marked ? Optional.of(MARKED_MEANWHILE) : Optional.empty();
    }

    /**
     * Sets the mark a waiting change asked for, after checking it again: the asker as who asked, the second admin as
     * who approved. A mark the field had for an older shape is taken away. Runs in the caller's transaction, with the
     * change held; the caller marks the change decided. Returns the mark set, or why it no longer applies.
     */
    Applied apply(IntentPendingChangeEntity c, String actor, String actorSub, String note, Instant now) {
        Optional<String> why = moved(c);
        if (why.isPresent()) {
            return new Applied(null, why.get());
        }
        Asked a = asked(c);
        LocalDateTime at = utc(now);
        marks.lockActive(c.getWsTenantName(), a.protocol(), a.owner(), a.tool(), a.path()).ifPresent(old -> {
            old.setStatus(IntentFieldMarkEntity.REMOVED);
            old.setActiveSlot(null);
            old.setRemovedBy(actor);
            old.setRemovedBySub(actorSub);
            old.setRemovedAt(at);
            old.setRemovedReason(SET_AGAIN);
            marks.saveAndFlush(old);
        });
        IntentFieldMarkEntity m = IntentFieldMarkEntity.builder()
                .id(UUID.randomUUID())
                .wsTenantName(c.getWsTenantName())
                .protocol(a.protocol())
                .ownerName(a.owner())
                .toolKey(a.tool())
                .fieldPath(a.path())
                .shapeS256(a.shapeS256())
                .status(IntentFieldMarkEntity.ACTIVE)
                .activeSlot(1)
                .reason(a.reason())
                .requestedBy(c.getRequestedBy())
                .requestedBySub(c.getRequestedBySub())
                .approvedBy(actor)
                .approvedBySub(actorSub)
                .approvalNote(note)
                .setAt(at)
                .changeId(c.getId())
                .build();
        marks.saveAndFlush(m);
        log.info("A second admin marked field '{}' of tool '{}' on '{}' as written by the system", a.path(),
                a.tool(), a.owner());
        return new Applied(m, null);
    }

    /** What setting a mark did: the mark, or why it no longer applies. */
    record Applied(IntentFieldMarkEntity mark, String stale) {
    }

    // ── Taking a mark away ──────────────────────────────────────────────────────────────────────────────────────

    /** One admin takes a field mark away, at once: it tightens what the gateway trusts. A reason is optional. */
    public Review remove(String tenant, UUID id, String reason, String actor, String actorSub, Instant now) {
        String why = reason == null || reason.isBlank() ? null : reason.strip();
        if (why != null && (why.codePointCount(0, why.length()) > SetupReviewService.REASON_MAX
                || why.codePoints().anyMatch(ch -> Character.isISOControl(ch) && ch != '\n' && ch != '\r'
                && ch != '\t'))) {
            return Review.refused(Status.BAD_REQUEST, BAD_REMOVE_REASON);
        }
        return inTx(() -> {
            IntentFieldMarkEntity m = id == null ? null : marks.lockById(id, tenant).orElse(null);
            if (m == null) {
                return Review.refused(Status.NOT_FOUND, NO_SUCH_MARK);
            }
            if (!IntentFieldMarkEntity.ACTIVE.equals(m.getStatus())) {
                return Review.refused(Status.CONFLICT, NOT_ACTIVE);
            }
            m.setStatus(IntentFieldMarkEntity.REMOVED);
            m.setActiveSlot(null);
            m.setRemovedBy(actor);
            m.setRemovedBySub(actorSub);
            m.setRemovedAt(utc(now));
            m.setRemovedReason(why);
            marks.saveAndFlush(m);
            log.info("An admin took away the mark on field '{}' of tool '{}' on '{}'", m.getFieldPath(),
                    m.getToolKey(), m.getOwnerName());
            return Review.done(Map.of("mark", markView(m)));
        });
    }

    static Map<String, Object> markView(IntentFieldMarkEntity m) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("id", m.getId().toString());
        v.put("kind", SYSTEM_FIELD_WORD);
        v.put("protocol", m.getProtocol());
        v.put("owner", m.getOwnerName());
        v.put("tool", m.getToolKey());
        v.put("path", m.getFieldPath());
        v.put("status", m.getStatus().toLowerCase(Locale.ROOT));
        v.put("reason", m.getReason());
        v.put("requestedBy", m.getRequestedBy());
        v.put("approvedBy", m.getApprovedBy());
        v.put("note", m.getApprovalNote());
        v.put("setAt", m.getSetAt().toString() + "Z");
        v.put("removedBy", m.getRemovedBy());
        v.put("removedAt", m.getRemovedAt() == null ? null : m.getRemovedAt().toString() + "Z");
        v.put("removedReason", m.getRemovedReason());
        return v;
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────────────

    private static LocalDateTime utc(Instant now) {
        return LocalDateTime.ofInstant(now, ZoneOffset.UTC);
    }

    private static String json(Object value) {
        try {
            return JSON.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("A mark change can't be written", e);
        }
    }

    private <T> T inTx(Supplier<T> work) {
        return tx == null ? work.get() : tx.execute(status -> work.get());
    }
}
