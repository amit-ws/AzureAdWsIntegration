package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Whether a tool or skill changed since the gateway first kept it (engine plan, build order step 27). Today's labels
 * ship with the gateway and carry no fingerprint of the definition they were written for, so the definition the
 * gateway first kept is the one a label is held against: trust on first use, the way MCP-Scan pins a tool's
 * description the first time it sees it and flags any later change. A label whose tool now declares something else is
 * flagged so an admin checks it still describes the tool; nothing is decided from it. From M3 (plan step 35) each label
 * keeps the fingerprint of the definition it was approved for, and that replaces this baseline.
 *
 * <p>Known limit, by design of trust on first use: a tool that had already changed before the gateway first kept it
 * isn't flagged here.
 */
@Component
public class DeclaredBaseline {

    private static final String ACTIVE = SnapshotDiff.ACTIVE;

    private final IntentCapabilitySnapshotRepository snapshots;
    private final IntentCapabilityDefinitionRepository definitions;

    public DeclaredBaseline(IntentCapabilitySnapshotRepository snapshots,
                            IntentCapabilityDefinitionRepository definitions) {
        this.snapshots = snapshots;
        this.definitions = definitions;
    }

    /**
     * One kept item that declares something other than what the gateway first kept from it.
     *
     * @param item          the kept row
     * @param kind          TOOL or SKILL
     * @param publishedName the name the gateway publishes it under
     * @param firstSeenAt   when the gateway first kept it (UTC)
     * @param lastChangedAt when its definition last changed (UTC)
     * @param changes       how many times its definition changed
     */
    public record Changed(UUID item, String kind, String publishedName, LocalDateTime firstSeenAt,
                          LocalDateTime lastChangedAt, int changes) {
    }

    /** The key {@link #byName} answers under: a kind and a published name. */
    public static String key(String kind, String publishedName) {
        return kind + "\n" + publishedName;
    }

    /**
     * Of the tools and skills a tenant keeps under these published names and lists now, those whose definition
     * differs from the first one kept, by {@link #key(String, String)}.
     */
    public Map<String, Changed> byName(String tenant, Collection<String> publishedNames) {
        if (tenant == null || publishedNames == null || publishedNames.isEmpty()) {
            return Map.of();
        }
        Map<String, Changed> out = new LinkedHashMap<>();
        for (Changed c : of(snapshots.findByWsTenantNameAndPublishedNameIn(tenant, publishedNames))) {
            out.put(key(c.kind(), c.publishedName()), c);
        }
        return out;
    }

    /** Of these kept rows, the listed tools and skills whose definition differs from the first one kept, by row. */
    public Map<UUID, Changed> byItem(Collection<IntentCapabilitySnapshotEntity> rows) {
        Map<UUID, Changed> out = new LinkedHashMap<>();
        for (Changed c : of(rows)) {
            out.put(c.item(), c);
        }
        return out;
    }

    private List<Changed> of(Collection<IntentCapabilitySnapshotEntity> rows) {
        List<IntentCapabilitySnapshotEntity> candidates = new ArrayList<>();
        for (IntentCapabilitySnapshotEntity row : rows) {
            // A row that never changed still declares its first definition; only listed tools and skills are held
            // against a label.
            if (row.getChangeCount() > 0 && ACTIVE.equals(row.getStatus()) && row.getPublishedName() != null
                    && ("TOOL".equals(row.getKind()) || "SKILL".equals(row.getKind()))) {
                candidates.add(row);
            }
        }
        if (candidates.isEmpty()) {
            return List.of();
        }
        Map<UUID, String> firstPin = new HashMap<>();
        Map<UUID, LocalDateTime> firstAt = new HashMap<>();
        for (Object[] v : definitions.pinsOf(candidates.stream().map(IntentCapabilitySnapshotEntity::getId).toList())) {
            UUID id = (UUID) v[0];
            LocalDateTime at = (LocalDateTime) v[2];
            LocalDateTime seen = firstAt.get(id);
            if (seen == null || (at != null && at.isBefore(seen))) {
                firstAt.put(id, at);
                firstPin.put(id, (String) v[1]);
            }
        }
        List<Changed> out = new ArrayList<>();
        for (IntentCapabilitySnapshotEntity row : candidates) {
            String first = firstPin.get(row.getId());
            // No version kept at all means nothing to hold the row against: it isn't flagged.
            if (first != null && !Objects.equals(first, row.getPin())) {
                out.add(new Changed(row.getId(), row.getKind(), row.getPublishedName(), row.getFirstSeenAt(),
                        row.getLastChangedAt(), row.getChangeCount()));
            }
        }
        return out;
    }
}
