package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Every change to what a tenant's tool servers and agents declare, in one list, and any change's old and new
 * declarations side by side (engine plan, build order step 27). Read-only: nothing here approves or decides anything.
 * A tool or skill with a label is marked, and flagged when it declares another version than the one its label was
 * approved for ({@link DeclaredBaseline}, build order step 35); that version and the one declared now can be compared
 * side by side. Texts were stored with configured credentials removed.
 */
@Service
public class DeclaredChangesView {

    /** The change types, in the order the list offers them. */
    public static final List<String> TYPES = List.of(SnapshotDiff.NEW, SnapshotDiff.CHANGED, SnapshotDiff.REDECLARED,
            SnapshotDiff.RETURNED, SnapshotDiff.GONE, SnapshotDiff.REMOVED, SnapshotDiff.MOVED);
    /** Changes per page unless the reader asks for fewer or more. */
    public static final int PAGE_DEFAULT = 50;
    /** The most changes one page holds. */
    public static final int PAGE_MOST = 200;

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final LocalDateTime NO_TIME = LocalDateTime.of(1970, 1, 1, 0, 0);
    private static final UUID NO_ID = new UUID(0, 0);

    private final SetupGate gate;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final IntentCapabilityDefinitionRepository definitions;
    private final IntentCapabilityEventRepository events;
    private final IntentCapabilitySyncRepository syncs;
    private final ToolLabelCatalog labels;
    private final DeclaredBaseline baseline;
    private final LabelStore store;

    public DeclaredChangesView(SetupGate gate, IntentCapabilitySnapshotRepository snapshots,
                               IntentCapabilityDefinitionRepository definitions,
                               IntentCapabilityEventRepository events, IntentCapabilitySyncRepository syncs,
                               ToolLabelCatalog labels, DeclaredBaseline baseline, LabelStore store) {
        this.gate = gate;
        this.snapshots = snapshots;
        this.definitions = definitions;
        this.events = events;
        this.syncs = syncs;
        this.labels = labels;
        this.baseline = baseline;
        this.store = store;
    }

    /** Where a page starts: after this change, in the list's order (newest first). */
    public record Position(LocalDateTime at, UUID id) {
    }

    /** Where the page after this change starts, or empty when the tenant keeps no such change. */
    @Transactional(readOnly = true)
    public Optional<Position> positionAfter(String tenant, UUID eventId) {
        return events.findByIdAndWsTenantName(eventId, tenant).map(e -> new Position(e.getOccurredAt(), e.getId()));
    }

    /**
     * One page of a tenant's changes, newest first.
     *
     * @param type     one of {@link #TYPES}, or null for every type
     * @param protocol with {@code owner}: only that server's or agent's changes; both null for every owner
     * @param after    where the page starts, or null for the newest
     * @param limit    how many changes at most (1 to {@value #PAGE_MOST})
     */
    @Transactional(readOnly = true)
    public Map<String, Object> changes(String tenant, String type, String protocol, String owner, Position after,
                                       int limit) {
        int size = Math.max(1, Math.min(PAGE_MOST, limit));
        boolean anyOwner = owner == null;
        List<IntentCapabilityEventEntity> page = events.page(tenant, type == null, type == null ? "" : type, anyOwner,
                anyOwner ? "" : protocol, anyOwner ? "" : owner, after == null,
                after == null ? NO_TIME : after.at(), after == null ? NO_ID : after.id(),
                PageRequest.of(0, size + 1));
        boolean more = page.size() > size;
        if (more) {
            page = page.subList(0, size);
        }

        Map<UUID, IntentCapabilitySnapshotEntity> rows = new HashMap<>();
        for (IntentCapabilitySnapshotEntity row : snapshots.findAllById(
                page.stream().map(IntentCapabilityEventEntity::getSnapshotId).distinct().toList())) {
            if (tenant.equals(row.getWsTenantName())) {
                rows.put(row.getId(), row);
            }
        }
        Map<UUID, IntentCapabilitySyncEntity> listings = new HashMap<>();
        for (IntentCapabilitySyncEntity s : syncs.findAllById(
                page.stream().map(IntentCapabilityEventEntity::getSyncId).distinct().toList())) {
            listings.put(s.getId(), s);
        }
        Map<UUID, DeclaredBaseline.Changed> changed = baseline.byItem(rows.values());

        List<Map<String, Object>> out = new ArrayList<>();
        for (IntentCapabilityEventEntity e : page) {
            IntentCapabilitySnapshotEntity row = rows.get(e.getSnapshotId());
            IntentCapabilitySyncEntity listing = listings.get(e.getSyncId());
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", e.getId());
            m.put("at", iso(e.getOccurredAt()));
            m.put("type", e.getEventType());
            m.put("protocol", e.getProtocol());
            m.put("owner", e.getOwnerName());
            m.put("kind", e.getKind());
            m.put("item", e.getSnapshotId());
            m.put("key", row == null ? null : row.getUpstreamKey());
            m.put("publishedName", row == null ? null : row.getPublishedName());
            m.put("itemStatus", row == null ? null : row.getStatus());
            m.put("fromStatus", e.getFromStatus());
            m.put("toStatus", e.getToStatus());
            m.put("fromPin", e.getFromPin());
            m.put("toPin", e.getToPin());
            m.put("members", members(e.getChangedMembers()));
            m.put("listing", e.getSyncId());
            m.put("trigger", listing == null ? null : listing.getTrigger());
            m.put("comparable", comparable(e));
            m.put("label", label(row, changed));
            out.add(m);
        }

        Map<String, Long> counts = new LinkedHashMap<>();
        for (String t : TYPES) {
            counts.put(t, 0L);
        }
        long total = 0;
        for (Object[] v : events.countByType(tenant, anyOwner, anyOwner ? "" : protocol, anyOwner ? "" : owner)) {
            long n = ((Number) v[1]).longValue();
            counts.merge((String) v[0], n, Long::sum);
            total += n;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("keeping", gate.isOpen());
        body.put("counts", counts);
        body.put("total", total);
        body.put("changes", out);
        body.put("next", more ? page.get(page.size() - 1).getId() : null);
        return body;
    }

    /** One change's declarations before and after it, or empty when the tenant keeps no such change. */
    @Transactional(readOnly = true)
    public Optional<Map<String, Object>> compareChange(String tenant, UUID eventId) {
        Optional<IntentCapabilityEventEntity> found = events.findByIdAndWsTenantName(eventId, tenant);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        IntentCapabilityEventEntity e = found.get();
        Optional<IntentCapabilitySnapshotEntity> row = snapshots.findByIdAndWsTenantName(e.getSnapshotId(), tenant);
        if (row.isEmpty()) {
            return Optional.empty();
        }
        List<IntentCapabilityDefinitionEntity> kept = definitions.findBySnapshotIdOrderByFirstSeenAtAsc(row.get().getId());
        IntentCapabilityDefinitionEntity before = SnapshotDiff.NEW.equals(e.getEventType()) ? null
                : version(kept, e.getFromDeclaredS256(), e.getFromPin(), e.getOccurredAt(), true);
        IntentCapabilityDefinitionEntity after = version(kept, e.getToDeclaredS256(), e.getToPin(),
                e.getOccurredAt(), false);
        Map<String, Object> change = new LinkedHashMap<>();
        change.put("id", e.getId());
        change.put("type", e.getEventType());
        change.put("at", iso(e.getOccurredAt()));
        change.put("trigger", syncs.findById(e.getSyncId()).map(IntentCapabilitySyncEntity::getTrigger).orElse(null));
        change.put("members", members(e.getChangedMembers()));
        Map<String, Object> body = bothVersions(row.get(), before, after);
        body.put("change", change);
        body.put("basis", "change");
        return Optional.of(body);
    }

    /**
     * What a tool or skill declares now beside the version its label was approved for, when it has a reviewed label at
     * its address (build order step 35); otherwise beside what the gateway first kept from it. Empty when the tenant
     * keeps no such item.
     */
    @Transactional(readOnly = true)
    public Optional<Map<String, Object>> compareItem(String tenant, UUID itemId) {
        Optional<IntentCapabilitySnapshotEntity> row = snapshots.findByIdAndWsTenantName(itemId, tenant);
        if (row.isEmpty()) {
            return Optional.empty();
        }
        Optional<StoredLabel> reviewed = reviewedAt(tenant, row.get());
        if (reviewed.isPresent()) {
            return Optional.of(sinceApproval(row.get(), reviewed.get()));
        }
        List<IntentCapabilityDefinitionEntity> kept = definitions.findBySnapshotIdOrderByFirstSeenAtAsc(itemId);
        IntentCapabilityDefinitionEntity first = kept.isEmpty() ? null : kept.get(0);
        Map<String, Object> body = bothVersions(row.get(), first, current(kept, row.get()));
        body.put("basis", "first");
        return Optional.of(body);
    }

    /**
     * What a label's tool declares now beside the version the label was approved for (build order step 35), also for
     * a label left at an address its server has since moved away from. Empty when the tenant has no such label or the
     * gateway keeps nothing of its tool.
     */
    @Transactional(readOnly = true)
    public Optional<Map<String, Object>> compareLabel(String tenant, UUID labelId) {
        Optional<StoredLabel> label = store.find(tenant, labelId);
        if (label.isEmpty()) {
            return Optional.empty();
        }
        StoredLabel l = label.get();
        String keyS256 = Pins.s256(l.key());
        for (IntentCapabilitySnapshotEntity row : snapshots.findByWsTenantNameAndProtocolAndOwnerName(tenant,
                l.protocol(), l.owner())) {
            if (l.label().type().name().equals(row.getKind()) && keyS256.equals(row.getUpstreamKeyS256())) {
                return Optional.of(sinceApproval(row, l));
            }
        }
        return Optional.empty();
    }

    /** The version a label was approved for beside the one its tool declares now. */
    private Map<String, Object> sinceApproval(IntentCapabilitySnapshotEntity row, StoredLabel l) {
        List<IntentCapabilityDefinitionEntity> kept = definitions.findBySnapshotIdOrderByFirstSeenAtAsc(row.getId());
        Map<String, Object> body = bothVersions(row, approvedVersion(kept, l), current(kept, row));
        body.put("basis", "label");
        Map<String, Object> approved = new LinkedHashMap<>();
        approved.put("labelId", l.id().toString());
        approved.put("version", l.version());
        approved.put("status", l.status().name());
        approved.put("approvedBy", l.approvedBy());
        approved.put("approvedAt", l.approvedAt() == null ? null : l.approvedAt().toString());
        approved.put("pin", l.pin());
        // Whether the label was reviewed at the address its tool is kept at now; a label left behind at an old
        // address decides nothing until the server comes back there.
        approved.put("atThisAddress", l.boundTo(row.getEndpointS256()));
        approved.put("origin", l.endpointOrigin());
        approved.put("sameVersion", l.pin() != null && l.pin().equals(row.getPin()));
        body.put("approved", approved);
        return body;
    }

    /**
     * The kept version a label was approved for: the newest with its fingerprint first seen by the time it was
     * approved, else the first with its fingerprint; null when the gateway never kept that version (a label written
     * for a version this gateway never saw).
     */
    private static IntentCapabilityDefinitionEntity approvedVersion(List<IntentCapabilityDefinitionEntity> kept,
                                                                    StoredLabel l) {
        if (l.pin() == null) {
            return null;
        }
        IntentCapabilityDefinitionEntity byThen = null;
        IntentCapabilityDefinitionEntity any = null;
        LocalDateTime approvedAt = l.approvedAt() == null ? null
                : LocalDateTime.ofInstant(l.approvedAt(), ZoneOffset.UTC);
        for (IntentCapabilityDefinitionEntity d : kept) {
            if (!l.pin().equals(d.getPin())) {
                continue;
            }
            if (any == null) {
                any = d;
            }
            if (approvedAt == null || d.getFirstSeenAt() == null || !d.getFirstSeenAt().isAfter(approvedAt)) {
                byThen = d;
            }
        }
        return byThen != null ? byThen : any;
    }

    /** The kept version the item declares now. */
    private static IntentCapabilityDefinitionEntity current(List<IntentCapabilityDefinitionEntity> kept,
                                                            IntentCapabilitySnapshotEntity row) {
        IntentCapabilityDefinitionEntity now = null;
        for (IntentCapabilityDefinitionEntity d : kept) {
            if (Objects.equals(d.getDeclaredS256(), row.getDeclaredS256())) {
                now = d;
            }
        }
        return now;
    }

    /** The reviewed label (Approved or Stale) of a kept tool or skill at the address it is kept at now. */
    private Optional<StoredLabel> reviewedAt(String tenant, IntentCapabilitySnapshotEntity row) {
        if (row.getEndpointS256() == null) {
            return Optional.empty();
        }
        for (StoredLabel l : store.all(tenant)) {
            if (l.status().applies() && l.label().type().name().equals(row.getKind())
                    && Objects.equals(l.protocol(), row.getProtocol()) && Objects.equals(l.owner(), row.getOwnerName())
                    && Objects.equals(Pins.s256(l.key()), row.getUpstreamKeyS256()) && l.boundTo(row.getEndpointS256())) {
                return Optional.of(l);
            }
        }
        return Optional.empty();
    }

    private Map<String, Object> bothVersions(IntentCapabilitySnapshotEntity row,
                                             IntentCapabilityDefinitionEntity before,
                                             IntentCapabilityDefinitionEntity after) {
        JsonNode a = before == null ? null : text(before);
        JsonNode b = after == null ? null : text(after);
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("id", row.getId());
        item.put("protocol", row.getProtocol());
        item.put("owner", row.getOwnerName());
        item.put("kind", row.getKind());
        item.put("key", row.getUpstreamKey());
        item.put("publishedName", row.getPublishedName());
        item.put("status", row.getStatus());
        item.put("changeCount", row.getChangeCount());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("item", item);
        body.put("before", version(before, a));
        body.put("after", version(after, b));
        body.put("members", memberRows(a, b));
        body.put("label", label(row, baseline.byItem(List.of(row))));
        return body;
    }

    /**
     * The kept version one side of a change is: by its declared digest when the change names it, else (a change
     * written before build order step 27) the newest version with the pin that was first seen by the change's time.
     * For the before side of such a change, a version first seen at the change itself is the new one, so it doesn't
     * count.
     */
    private static IntentCapabilityDefinitionEntity version(List<IntentCapabilityDefinitionEntity> kept,
                                                            String declared, String pin, LocalDateTime at,
                                                            boolean before) {
        if (declared != null) {
            for (IntentCapabilityDefinitionEntity d : kept) {
                if (declared.equals(d.getDeclaredS256())) {
                    return d;
                }
            }
            return null;
        }
        IntentCapabilityDefinitionEntity found = null;
        for (IntentCapabilityDefinitionEntity d : kept) {
            boolean inTime = before ? d.getFirstSeenAt().isBefore(at) : !d.getFirstSeenAt().isAfter(at);
            if (Objects.equals(pin, d.getPin()) && inTime) {
                found = d;
            }
        }
        return found;
    }

    private static Map<String, Object> version(IntentCapabilityDefinitionEntity d, JsonNode value) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("exists", d != null);
        m.put("pin", d == null ? null : d.getPin());
        m.put("firstSeenAt", d == null ? null : iso(d.getFirstSeenAt()));
        // A version is kept without its text when it was too large to keep (over 1 MiB) or unreadable.
        m.put("kept", value != null);
        m.put("value", value);
        return m;
    }

    /**
     * Every top-level member of either side, changed ones first, each with its value before and after (null when that
     * side has no such member or wasn't kept).
     */
    private static List<Map<String, Object>> memberRows(JsonNode a, JsonNode b) {
        Set<String> names = new TreeSet<>();
        for (JsonNode n : new JsonNode[]{a, b}) {
            if (n != null && n.isObject()) {
                for (Iterator<String> it = n.fieldNames(); it.hasNext(); ) {
                    names.add(it.next());
                }
            }
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (String name : names) {
            JsonNode x = a == null ? null : a.get(name);
            JsonNode y = b == null ? null : b.get(name);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", name);
            m.put("before", x);
            m.put("after", y);
            m.put("changed", a != null && b != null && !Objects.equals(x, y));
            out.add(m);
        }
        out.sort(Comparator.comparing((Map<String, Object> m) -> !Boolean.TRUE.equals(m.get("changed"))));
        return out;
    }

    /** The tool's or skill's label, and whether its tool changed since the label was approved. */
    private Map<String, Object> label(IntentCapabilitySnapshotEntity row, Map<UUID, DeclaredBaseline.Changed> changed) {
        return row == null ? null : labelOf(labels, row, changed.containsKey(row.getId()));
    }

    /**
     * A kept tool's, skill's, prompt's or resource's label as the admin's views show it: the tenant's approved label
     * that applies to this server or agent and name where it is now, with its name, effect, state and version, and
     * whether the tool declares another version than the one the label was approved for (build order step 35); null
     * when no approved label applies to it.
     */
    static Map<String, Object> labelOf(ToolLabelCatalog labels, IntentCapabilitySnapshotEntity row, boolean changed) {
        if (row.getPublishedName() == null) {
            return null;
        }
        // A prompt, resource or address template has a label too (build order step 85).
        CapabilityType type = LabelStore.LABELLED_KINDS.contains(row.getKind()) ? CapabilityType.valueOf(row.getKind())
                : null;
        if (type == null) {
            return null;
        }
        Optional<StoredLabel> l = labels.findByKey(row.getWsTenantName(), type, row.getOwnerName(),
                row.getUpstreamKey());
        if (l.isEmpty()) {
            return null;
        }
        ToolLabel label = l.get().label();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", label.name());
        m.put("effect", label.effect() == null ? null : label.effect().name().toLowerCase(Locale.ROOT));
        m.put("status", l.get().status().name());
        m.put("version", l.get().version());
        m.put("id", l.get().id().toString());
        m.put("changedSinceApproval", changed);
        return m;
    }

    private static boolean comparable(IntentCapabilityEventEntity e) {
        String t = e.getEventType();
        if (SnapshotDiff.CHANGED.equals(t) || SnapshotDiff.REDECLARED.equals(t)) {
            return true;
        }
        // Back with a different declaration than it had when it left.
        return SnapshotDiff.RETURNED.equals(t) && (!Objects.equals(e.getFromPin(), e.getToPin())
                || (e.getFromDeclaredS256() != null && !e.getFromDeclaredS256().equals(e.getToDeclaredS256())));
    }

    private static List<String> members(String joined) {
        return joined == null || joined.isBlank() ? List.of() : List.of(joined.split(","));
    }

    /**
     * The text a version is read from: for a server, what it declares (name, title, version and instructions); for
     * anything else, its definition.
     */
    private static JsonNode text(IntentCapabilityDefinitionEntity d) {
        String t = d.getDeclaredText() != null ? d.getDeclaredText() : d.getDefinitionText();
        if (t == null) {
            return null;
        }
        try {
            return JSON.readTree(t);
        } catch (Exception e) {
            return null;
        }
    }

    private static String iso(LocalDateTime at) {
        return at == null ? null : at.toInstant(ZoneOffset.UTC).toString();
    }

    /** The names {@link #TYPES} accepts, upper-cased; null when the text names none. */
    public static String typeOf(String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        String t = text.trim().toUpperCase(Locale.ROOT);
        return TYPES.contains(t) ? t : null;
    }
}
