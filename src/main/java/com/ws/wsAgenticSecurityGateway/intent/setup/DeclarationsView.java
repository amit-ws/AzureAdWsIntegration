package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;

/**
 * What tool servers and agents declare, as kept for one tenant, for the admin's read-only route (engine plan, build
 * order step 26): each owner with its counts and last listing, one owner's items with their current declarations, and
 * one item's history. Everything here is the server's or agent's own claim, recorded as read: nothing in it was
 * checked. Texts were stored with configured credentials removed.
 */
@Service
public class DeclarationsView {

    /** The most history entries one read returns. */
    static final int HISTORY_MOST = 50;

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String ADMIN_REMOVE = CapabilitySnapshotStore.ADMIN_REMOVE;

    private final SetupGate gate;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final IntentCapabilityDefinitionRepository definitions;
    private final IntentCapabilityEventRepository events;
    private final IntentCapabilitySyncRepository syncs;
    private final ToolLabelCatalog labels;
    private final DeclaredBaseline baseline;
    private final IntentCapabilityResultCheckRepository resultChecks;

    public DeclarationsView(SetupGate gate, IntentCapabilitySnapshotRepository snapshots,
                            IntentCapabilityDefinitionRepository definitions, IntentCapabilityEventRepository events,
                            IntentCapabilitySyncRepository syncs, ToolLabelCatalog labels,
                            DeclaredBaseline baseline, IntentCapabilityResultCheckRepository resultChecks) {
        this.gate = gate;
        this.snapshots = snapshots;
        this.definitions = definitions;
        this.labels = labels;
        this.baseline = baseline;
        this.events = events;
        this.syncs = syncs;
        this.resultChecks = resultChecks;
    }

    /**
     * Every owner the tenant keeps declarations of, with its items' counts by status (its own server or card row
     * not counted, as in {@link #owner}) and its last listing.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> owners(String tenant) {
        Map<String, Map<String, Object>> byOwner = new TreeMap<>();
        for (Object[] row : snapshots.countByOwnerAndStatus(tenant)) {
            String protocol = (String) row[0];
            String owner = (String) row[1];
            Map<String, Object> o = byOwner.computeIfAbsent(protocol + "\n" + owner, k -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("protocol", protocol);
                m.put("owner", owner);
                m.put("active", 0L);
                m.put("gone", 0L);
                m.put("removed", 0L);
                return m;
            });
            o.put(statusKey((String) row[2]), row[3] == null ? 0L : ((Number) row[3]).longValue());
        }
        List<Map<String, Object>> owners = new ArrayList<>();
        for (Map<String, Object> o : byOwner.values()) {
            o.put("lastListing", lastListing(tenant, (String) o.get("protocol"), (String) o.get("owner")));
            owners.add(o);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("keeping", gate.isOpen());
        body.put("owners", owners);
        return body;
    }

    /**
     * One owner's kept items, each with its current declaration, plus its own row and last listing. A tool also
     * carries how its answers compared with its declared output shape, for the version it declares now (null when
     * none of that version's answers were counted).
     */
    @Transactional(readOnly = true)
    public Map<String, Object> owner(String tenant, String protocol, String owner) {
        List<IntentCapabilitySnapshotEntity> rows =
                new ArrayList<>(snapshots.findByWsTenantNameAndProtocolAndOwnerName(tenant, protocol, owner));
        Map<UUID, IntentCapabilityDefinitionEntity> current = new HashMap<>();
        for (IntentCapabilityDefinitionEntity d : definitions.findCurrentForOwner(tenant, protocol, owner)) {
            current.put(d.getSnapshotId(), d);
        }
        rows.sort(Comparator.comparing(IntentCapabilitySnapshotEntity::getKind)
                .thenComparing(IntentCapabilitySnapshotEntity::getUpstreamKey));
        Map<UUID, DeclaredBaseline.Changed> changed = baseline.byItem(rows);
        Map<String, IntentCapabilityResultCheckEntity> counted = new HashMap<>();
        for (IntentCapabilityResultCheckEntity c : resultChecks.findByWsTenantNameAndProtocolAndOwnerName(tenant,
                protocol, owner)) {
            counted.put(versionKey(c.getUpstreamKeyS256(), c.getPin()), c);
        }
        Map<String, Object> self = null;
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Long> counts = new LinkedHashMap<>();
        counts.put("active", 0L);
        counts.put("gone", 0L);
        counts.put("removed", 0L);
        for (IntentCapabilitySnapshotEntity row : rows) {
            IntentCapabilityDefinitionEntity d = current.get(row.getId());
            Map<String, Object> item = item(row, d);
            if ("SERVER".equals(row.getKind()) || "CARD".equals(row.getKind())) {
                self = item;
                continue;
            }
            counts.merge(statusKey(row.getStatus()), 1L, Long::sum);
            item.put("label", DeclaredChangesView.labelOf(labels, row, changed.containsKey(row.getId())));
            if ("TOOL".equals(row.getKind())) {
                item.put("resultChecks", resultChecks(counted.get(versionKey(row.getUpstreamKeyS256(), row.getPin()))));
            }
            items.add(item);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("keeping", gate.isOpen());
        body.put("protocol", protocol);
        body.put("owner", owner);
        body.put("self", self);
        body.put("lastListing", lastListing(tenant, protocol, owner));
        body.put("counts", counts);
        body.put("items", items);
        return body;
    }

    /** One item's changes, newest first (at most {@value #HISTORY_MOST}), or empty when the tenant keeps no such item. */
    @Transactional(readOnly = true)
    public Optional<Map<String, Object>> history(String tenant, UUID itemId) {
        Optional<IntentCapabilitySnapshotEntity> found = snapshots.findByIdAndWsTenantName(itemId, tenant);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        IntentCapabilitySnapshotEntity row = found.get();
        List<IntentCapabilityEventEntity> changes = events.findBySnapshotIdAndWsTenantNameOrderByOccurredAtDesc(
                itemId, tenant, PageRequest.of(0, HISTORY_MOST));
        Map<UUID, String> triggers = new HashMap<>();
        for (IntentCapabilitySyncEntity s : syncs.findAllById(changes.stream()
                .map(IntentCapabilityEventEntity::getSyncId).distinct().toList())) {
            triggers.put(s.getId(), s.getTrigger());
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (IntentCapabilityEventEntity e : changes) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("type", e.getEventType());
            m.put("at", iso(e.getOccurredAt()));
            m.put("trigger", triggers.get(e.getSyncId()));
            m.put("fromStatus", e.getFromStatus());
            m.put("toStatus", e.getToStatus());
            m.put("fromPin", e.getFromPin());
            m.put("toPin", e.getToPin());
            m.put("changedMembers", e.getChangedMembers() == null ? List.of()
                    : List.of(e.getChangedMembers().split(",")));
            out.add(m);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("item", Map.of("id", row.getId(), "kind", row.getKind(), "key", row.getUpstreamKey(),
                "status", row.getStatus()));
        body.put("events", out);
        body.put("more", out.size() >= HISTORY_MOST);
        return Optional.of(body);
    }

    private Map<String, Object> item(IntentCapabilitySnapshotEntity row, IntentCapabilityDefinitionEntity d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", row.getId());
        m.put("kind", row.getKind());
        m.put("key", row.getUpstreamKey());
        m.put("publishedName", row.getPublishedName());
        m.put("status", row.getStatus());
        m.put("pin", row.getPin());
        m.put("pinFormat", row.getPinFormat());
        m.put("firstSeenAt", iso(row.getFirstSeenAt()));
        m.put("lastSeenAt", iso(row.getLastSeenAt()));
        m.put("lastChangedAt", iso(row.getLastChangedAt()));
        m.put("statusChangedAt", iso(row.getStatusChangedAt()));
        m.put("changeCount", row.getChangeCount());
        m.put("endpointOrigin", row.getEndpointOrigin());
        m.put("definition", d == null ? null : parse(d.getDefinitionText()));
        m.put("definitionKept", d != null && d.getDefinitionText() != null);
        if (d != null && d.getDeclaredText() != null) {
            m.put("declared", parse(d.getDeclaredText()));
        }
        return m;
    }

    private static String versionKey(String keyS256, String pin) {
        return keyS256 + "\n" + pin;
    }

    /** One tool version's answer counts, as the dashboard shows them; null when none were counted. */
    static Map<String, Object> resultChecks(IntentCapabilityResultCheckEntity c) {
        if (c == null) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("results", c.getResults());
        m.put("conforming", c.getConforming());
        m.put("nonconforming", c.getNonconforming());
        m.put("missingStructured", c.getMissingStructured());
        m.put("unchecked", c.getUnchecked());
        m.put("toolErrors", c.getToolErrors());
        m.put("firstAt", iso(c.getFirstAt()));
        m.put("lastAt", iso(c.getLastAt()));
        m.put("lastConformingAt", iso(c.getLastConformingAt()));
        m.put("lastProblemAt", iso(c.getLastProblemAt()));
        m.put("lastReason", c.getLastReason());
        return m;
    }

    private Map<String, Object> lastListing(String tenant, String protocol, String owner) {
        return syncs.findFirstByWsTenantNameAndProtocolAndOwnerNameAndAppliedTrueAndTriggerNotOrderByAppliedAtDesc(
                tenant, protocol, owner, ADMIN_REMOVE).map(DeclarationsView::listing).orElse(null);
    }

    private static Map<String, Object> listing(IntentCapabilitySyncEntity s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("at", iso(s.getAppliedAt()));
        m.put("trigger", s.getTrigger());
        m.put("outcomes", outcomes(s.getOutcomes()));
        m.put("agreedVersion", s.getAgreedVersion());
        m.put("declaredVersion", s.getDeclaredVersion());
        m.put("signatureStatus", s.getSignatureStatus());
        m.put("endpointOrigin", s.getEndpointOrigin());
        m.put("notes", s.getNotes() == null ? List.of() : List.of(s.getNotes().split("; ")));
        return m;
    }

    /** "TOOL=COMPLETED:133;PROMPT=NOT_OFFERED" as a list of kind, status and count. */
    static List<Map<String, Object>> outcomes(String text) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (text == null || text.isBlank()) {
            return out;
        }
        for (String part : text.split(";")) {
            int eq = part.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String status = part.substring(eq + 1);
            Integer count = null;
            int colon = status.indexOf(':');
            if (colon > 0) {
                try {
                    count = Integer.parseInt(status.substring(colon + 1));
                } catch (NumberFormatException e) {
                    count = null;
                }
                status = status.substring(0, colon);
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("kind", part.substring(0, eq));
            m.put("status", status);
            m.put("count", count);
            out.add(m);
        }
        return out;
    }

    private static String statusKey(String status) {
        if (SnapshotDiff.GONE.equals(status)) {
            return "gone";
        }
        return SnapshotDiff.REMOVED.equals(status) ? "removed" : "active";
    }

    private static JsonNode parse(String text) {
        if (text == null) {
            return null;
        }
        try {
            return JSON.readTree(text);
        } catch (Exception e) {
            return null;
        }
    }

    private static String iso(LocalDateTime at) {
        return at == null ? null : at.toInstant(ZoneOffset.UTC).toString();
    }
}
