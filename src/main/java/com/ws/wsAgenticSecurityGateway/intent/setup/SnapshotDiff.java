package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Function;

/**
 * Compares one listing with the kept rows of its owner and says what changed (engine M2, design 5.4 to 5.6). Pure: it
 * changes the row objects it is given and returns the new rows, definitions and events, and writes nothing itself.
 * <ul>
 *   <li>A listed item with no row is NEW; with the same pin it is unchanged (only its last-seen time moves), or
 *       REDECLARED when only what is recorded beside the pin changed; with another pin it is CHANGED, naming the
 *       members that differ. A GONE or REMOVED row listed again is RETURNED and keeps its first-seen time.</li>
 *   <li>Only a kind whose listing completed (an empty or not-offered one included) can mark its missing rows GONE; a
 *       kind that failed or wasn't listed leaves its rows as they are, and so does an item that couldn't be
 *       fingerprinted.</li>
 *   <li>A new address is one MOVED event on the owner's own row (the server or the card), and every row of the owner
 *       takes the new address.</li>
 * </ul>
 */
final class SnapshotDiff {

    static final String ACTIVE = "ACTIVE";
    static final String GONE = "GONE";
    static final String REMOVED = "REMOVED";

    static final String NEW = "NEW";
    static final String CHANGED = "CHANGED";
    static final String REDECLARED = "REDECLARED";
    static final String RETURNED = "RETURNED";
    static final String MOVED = "MOVED";

    static final String LISTED_TWICE = "A name was listed twice; the last one was kept.";
    static final String NOTHING_FINISHED = "The listing didn't finish, so nothing was marked as gone.";
    static final String PART_FINISHED =
            "Part of the listing didn't finish, so only the kinds that finished were checked for anything gone.";

    private static final ObjectMapper JSON = new ObjectMapper();

    private SnapshotDiff() {
    }

    /**
     * One declared item, with the texts that would be kept for it (credentials removed, sizes capped).
     *
     * @param item             the item and its pins
     * @param definitionText   the definition's standard form as kept, or null when too large to keep
     * @param declaredText     the readable declaration (server or card), or null
     * @param signatureSummary the card's signature headers, or null
     */
    record Declared(DeclaredCapability item, String definitionText, String declaredText, String signatureSummary) {
    }

    /** The kept texts of a row's current definition, read only when the diff needs them. */
    record Stored(String definitionText, String declaredText) {
    }

    /** A definition to keep, once per declared digest of a row. */
    record NewDefinition(IntentCapabilitySnapshotEntity row, Declared declared) {
    }

    /** Everything one listing (or removal) changes. */
    static final class Result {
        final List<IntentCapabilitySnapshotEntity> inserted = new ArrayList<>();
        /** Kept rows this listing changed, by id (rows compare by every field, so not by equals). */
        final Map<UUID, IntentCapabilitySnapshotEntity> touched = new LinkedHashMap<>();
        final List<NewDefinition> definitions = new ArrayList<>();
        final List<IntentCapabilityEventEntity> events = new ArrayList<>();
        final List<String> notes = new ArrayList<>();
        int newCount;
        int changedCount;
        int redeclaredCount;
        int returnedCount;
        int goneCount;
        int removedCount;
        int unchangedCount;
        int skippedCount;
    }

    /** What the diff needs from the listing itself. */
    record Listing(String tenant, String protocol, String owner, Map<String, ListingOutcome> outcomes,
                   List<Declared> items, Collection<String> skippedKeys, String endpointS256,
                   String endpointOrigin) {
    }

    /** The key a row and an item share: kind and the key's digest. */
    static String key(String kind, String upstreamKeyS256) {
        return kind + "\n" + upstreamKeyS256;
    }

    /** The same key for an item left out of the fingerprints, from its raw key. */
    static String skippedKey(String kind, String upstreamKey) {
        return key(kind, Pins.s256(upstreamKey == null ? "" : upstreamKey));
    }

    /**
     * Applies one listing to the owner's rows.
     *
     * @param rows   every kept row of the owner (any status)
     * @param stored the kept texts of a row's current definition (called only for a row whose pin or record changed)
     */
    static Result apply(List<IntentCapabilitySnapshotEntity> rows, Listing listing, UUID syncId, LocalDateTime now,
                        Function<IntentCapabilitySnapshotEntity, Stored> stored) {
        Result r = new Result();
        Map<String, IntentCapabilitySnapshotEntity> byKey = new LinkedHashMap<>();
        for (IntentCapabilitySnapshotEntity row : rows) {
            byKey.put(key(row.getKind(), row.getUpstreamKeyS256()), row);
        }
        Set<String> skipped = Set.copyOf(listing.skippedKeys());
        r.skippedCount = skipped.size();

        Map<String, Declared> items = new LinkedHashMap<>();
        boolean twice = false;
        for (Declared d : listing.items()) {
            String k = key(d.item().kind(), d.item().upstreamKeyS256());
            if (items.put(k, d) != null) {
                twice = true;
            }
        }
        if (twice) {
            r.notes.add(LISTED_TWICE);
        }

        for (Map.Entry<String, Declared> e : items.entrySet()) {
            Declared d = e.getValue();
            DeclaredCapability item = d.item();
            IntentCapabilitySnapshotEntity row = byKey.get(e.getKey());
            if (row == null) {
                row = IntentCapabilitySnapshotEntity.builder()
                        .id(UUID.randomUUID())
                        .wsTenantName(listing.tenant())
                        .protocol(listing.protocol())
                        .ownerName(listing.owner())
                        .kind(item.kind())
                        .upstreamKey(item.upstreamKey())
                        .upstreamKeyS256(item.upstreamKeyS256())
                        .publishedName(item.publishedName())
                        .pinFormat(item.format().tag())
                        .pin(item.pin())
                        .declaredS256(item.declaredS256())
                        .status(ACTIVE)
                        .endpointS256(listing.endpointS256())
                        .endpointOrigin(listing.endpointOrigin())
                        .firstSeenAt(now)
                        .lastSeenAt(now)
                        .statusChangedAt(now)
                        .changeCount(0)
                        .lastSyncId(syncId)
                        .build();
                r.inserted.add(row);
                r.definitions.add(new NewDefinition(row, d));
                r.events.add(event(row, listing, NEW, null, ACTIVE, null, item.pin(), null, item.declaredS256(),
                        null, syncId, now));
                r.newCount++;
                continue;
            }
            String oldStatus = row.getStatus();
            String oldPin = row.getPin();
            String oldDeclared = row.getDeclaredS256();
            boolean pinChanged = !oldPin.equals(item.pin());
            boolean declaredChanged = !row.getDeclaredS256().equals(item.declaredS256());
            String members = null;
            if (pinChanged) {
                Stored was = stored.apply(row);
                members = changedMembers(was == null ? null : was.definitionText(), d.definitionText());
            } else if (declaredChanged) {
                Stored was = stored.apply(row);
                members = changedMembers(was == null ? null : was.declaredText(), d.declaredText());
            }
            row.setLastSeenAt(now);
            row.setLastSyncId(syncId);
            row.setPublishedName(item.publishedName());
            if (pinChanged) {
                row.setPreviousPin(oldPin);
                row.setPin(item.pin());
                row.setPinFormat(item.format().tag());
                row.setChangeCount(row.getChangeCount() + 1);
                row.setLastChangedAt(now);
            }
            if (declaredChanged) {
                row.setDeclaredS256(item.declaredS256());
                r.definitions.add(new NewDefinition(row, d));
            }
            if (!ACTIVE.equals(oldStatus)) {
                row.setStatus(ACTIVE);
                row.setStatusChangedAt(now);
                r.events.add(event(row, listing, RETURNED, oldStatus, ACTIVE, oldPin, item.pin(), oldDeclared,
                        item.declaredS256(), members, syncId, now));
                r.returnedCount++;
            } else if (pinChanged) {
                r.events.add(event(row, listing, CHANGED, ACTIVE, ACTIVE, oldPin, item.pin(), oldDeclared,
                        item.declaredS256(), members, syncId, now));
                r.changedCount++;
            } else if (declaredChanged) {
                r.events.add(event(row, listing, REDECLARED, ACTIVE, ACTIVE, oldPin, item.pin(), oldDeclared,
                        item.declaredS256(), members, syncId, now));
                r.redeclaredCount++;
            } else {
                r.unchangedCount++;
            }
            r.touched.put(row.getId(), row);
        }

        int complete = 0;
        int unfinished = 0;
        for (ListingOutcome o : listing.outcomes().values()) {
            if (o.isComplete()) {
                complete++;
            } else {
                unfinished++;
            }
        }
        if (unfinished > 0) {
            r.notes.add(complete == 0 ? NOTHING_FINISHED : PART_FINISHED);
        }
        for (IntentCapabilitySnapshotEntity row : rows) {
            String k = key(row.getKind(), row.getUpstreamKeyS256());
            ListingOutcome outcome = listing.outcomes().get(row.getKind());
            if (!ACTIVE.equals(row.getStatus()) || items.containsKey(k) || skipped.contains(k)
                    || outcome == null || !outcome.isComplete()) {
                continue;
            }
            row.setStatus(GONE);
            row.setStatusChangedAt(now);
            row.setLastSyncId(syncId);
            r.events.add(event(row, listing, GONE, ACTIVE, GONE, row.getPin(), row.getPin(), row.getDeclaredS256(),
                    row.getDeclaredS256(), null, syncId, now));
            r.goneCount++;
            r.touched.put(row.getId(), row);
        }

        if (listing.endpointS256() != null) {
            IntentCapabilitySnapshotEntity own = ownerRow(rows);
            if (own != null && own.getEndpointS256() != null
                    && !own.getEndpointS256().equals(listing.endpointS256())) {
                r.events.add(event(own, listing, MOVED, own.getStatus(), own.getStatus(), own.getPin(), own.getPin(),
                        own.getDeclaredS256(), own.getDeclaredS256(), null, syncId, now));
            }
            for (IntentCapabilitySnapshotEntity row : rows) {
                if (!listing.endpointS256().equals(row.getEndpointS256())) {
                    row.setEndpointS256(listing.endpointS256());
                    row.setEndpointOrigin(listing.endpointOrigin());
                    r.touched.put(row.getId(), row);
                }
            }
        }
        return r;
    }

    /** An admin removed the owner: every row not already removed becomes REMOVED, with one event each. */
    static Result remove(List<IntentCapabilitySnapshotEntity> rows, String tenant, String protocol, String owner,
                         UUID syncId, LocalDateTime now) {
        Result r = new Result();
        Listing who = new Listing(tenant, protocol, owner, Map.of(), List.of(), List.of(), null, null);
        for (IntentCapabilitySnapshotEntity row : rows) {
            if (REMOVED.equals(row.getStatus())) {
                continue;
            }
            String from = row.getStatus();
            row.setStatus(REMOVED);
            row.setStatusChangedAt(now);
            row.setLastSyncId(syncId);
            r.events.add(event(row, who, REMOVED, from, REMOVED, row.getPin(), row.getPin(), row.getDeclaredS256(),
                    row.getDeclaredS256(), null, syncId, now));
            r.removedCount++;
            r.touched.put(row.getId(), row);
        }
        return r;
    }

    /**
     * The top-level members whose standard form differs between two kept texts, sorted and joined by commas; null
     * when either text is missing or isn't an object (too large to keep, or unreadable).
     */
    static String changedMembers(String before, String after) {
        JsonNode a = object(before);
        JsonNode b = object(after);
        if (a == null || b == null) {
            return null;
        }
        Set<String> names = new TreeSet<>();
        for (Iterator<String> it = a.fieldNames(); it.hasNext(); ) {
            names.add(it.next());
        }
        for (Iterator<String> it = b.fieldNames(); it.hasNext(); ) {
            names.add(it.next());
        }
        List<String> differ = new ArrayList<>();
        for (String name : names) {
            JsonNode x = a.get(name);
            JsonNode y = b.get(name);
            if (x == null ? y != null : !x.equals(y)) {
                differ.add(name);
            }
        }
        return differ.isEmpty() ? null : String.join(",", differ);
    }

    private static JsonNode object(String text) {
        if (text == null) {
            return null;
        }
        try {
            JsonNode node = JSON.readTree(text);
            return node != null && node.isObject() ? node : null;
        } catch (Exception e) {
            return null;
        }
    }

    /** The owner's own row: its server row (MCP) or its card row (A2A). */
    private static IntentCapabilitySnapshotEntity ownerRow(List<IntentCapabilitySnapshotEntity> rows) {
        for (IntentCapabilitySnapshotEntity row : rows) {
            if ("SERVER".equals(row.getKind()) || "CARD".equals(row.getKind())) {
                return row;
            }
        }
        return null;
    }

    private static IntentCapabilityEventEntity event(IntentCapabilitySnapshotEntity row, Listing listing, String type,
                                                     String fromStatus, String toStatus, String fromPin, String toPin,
                                                     String fromDeclared, String toDeclared, String members,
                                                     UUID syncId, LocalDateTime now) {
        return IntentCapabilityEventEntity.builder()
                .id(UUID.randomUUID())
                .snapshotId(row.getId())
                .wsTenantName(listing.tenant())
                .protocol(listing.protocol())
                .ownerName(listing.owner())
                .kind(row.getKind())
                .upstreamKeyS256(row.getUpstreamKeyS256())
                .eventType(type)
                .fromStatus(fromStatus)
                .toStatus(toStatus)
                .fromPin(fromPin)
                .toPin(toPin)
                .fromDeclaredS256(fromDeclared)
                .toDeclaredS256(toDeclared)
                .changedMembers(members)
                .syncId(syncId)
                .occurredAt(now)
                .build();
    }
}
