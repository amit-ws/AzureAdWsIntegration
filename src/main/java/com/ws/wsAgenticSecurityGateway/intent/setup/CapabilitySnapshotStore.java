package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityOwnerRemovedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.common.crypto.KnownSecrets;
import jakarta.annotation.PostConstruct;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Writes what tool servers and agents declare (engine M2, design 5.5): one listing, one late listing or one admin
 * removal at a time, always inside the caller's new transaction (the pinner's), under the owner's lock. Every text
 * it keeps has the configured credentials removed first; the fingerprints cover the declarations as read. Replaying a
 * listing changes nothing, since each listing is compared with what is kept.
 */
@Service
public class CapabilitySnapshotStore {

    /** A declaration's standard form larger than this is not kept, only its fingerprint. */
    static final int MAX_DEFINITION_BYTES = 1024 * 1024;

    /** A server's instructions are kept up to this many bytes; the fingerprint covers all of them. */
    static final int MAX_INSTRUCTIONS_BYTES = 64 * 1024;

    static final String TOO_LARGE = "A declaration was too large to keep; only its fingerprint was kept.";
    static final String CREDENTIAL_REMOVED = "A credential in the declaration was removed before storing; the "
            + "fingerprint covers the declaration as read.";
    static final String LATE = "An older listing arrived late and was skipped.";
    static final String INSTRUCTIONS_CUT = "The server's instructions were cut to 64 KiB for storage; the fingerprint "
            + "covers all of them.";

    /** The unique keys the records rely on. */
    static final int SETUP_KEYS = 3;

    /** The trigger kept on an admin removal's row. */
    static final String ADMIN_REMOVE = CapabilitySyncEvent.Trigger.ADMIN_REMOVE.name();
    /** The triggers kept on a removal's row: an admin's, and the nightly check's for settings that are gone. */
    static final List<String> REMOVALS = List.of(ADMIN_REMOVE, CapabilitySyncEvent.Trigger.NIGHTLY_REMOVE.name());

    private static final ObjectMapper JSON = new ObjectMapper();

    private final SetupGate gate;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final IntentCapabilityDefinitionRepository definitions;

    @PersistenceContext
    private EntityManager em;

    public CapabilitySnapshotStore(SetupGate gate, IntentCapabilitySnapshotRepository snapshots,
                                   IntentCapabilityDefinitionRepository definitions) {
        this.gate = gate;
        this.snapshots = snapshots;
        this.definitions = definitions;
    }

    /** What one write did, for the log line and the changed event. */
    record Summary(UUID syncId, boolean applied, int changes, int newCount, int changedCount, int redeclaredCount,
                   int returnedCount, int goneCount, int removedCount, int unchangedCount, int skippedCount,
                   String outcomes) {
    }

    /**
     * The three unique keys that make the records safe must exist while the gateway keeps them, or it doesn't start
     * (Hibernate only logs a warning when it can't create them). The third makes counting tool answers additive.
     */
    @PostConstruct
    void checkKeys() {
        if (!gate.isOpen()) {
            return;
        }
        long found = snapshots.countSetupKeys();
        if (found != SETUP_KEYS) {
            throw new IllegalStateException("The tables that keep what tool servers and agents declare are missing "
                    + "their unique keys (found " + found + " of " + SETUP_KEYS + ": uk_intent_capability_snapshot_key, "
                    + "uk_intent_capability_definition_declared, uk_intent_capability_result_check_pin), so they "
                    + "can't be kept safely. Recreate those tables, or set ws.gateway.intent.setup.enabled=false to "
                    + "start without keeping them");
        }
    }

    /** Keeps one listing: new, changed, returned and gone items, with their versions and one sync row. */
    Summary apply(CapabilitySyncEvent e, Instant now) {
        UUID syncId = UUID.randomUUID();
        LocalDateTime at = utc(now);
        Set<String> notes = new LinkedHashSet<>(e.notes());
        List<SnapshotDiff.Declared> declared = new ArrayList<>();
        for (DeclaredCapability item : e.items()) {
            declared.add(prepare(item, notes));
        }
        List<String> skippedKeys = e.skipped().stream()
                .map(s -> SnapshotDiff.skippedKey(s.kind(), s.upstreamKey())).toList();
        List<IntentCapabilitySnapshotEntity> rows =
                snapshots.findByWsTenantNameAndProtocolAndOwnerName(e.tenant(), e.protocol(), e.owner());
        SnapshotDiff.Result r = SnapshotDiff.apply(rows, new SnapshotDiff.Listing(e.tenant(), e.protocol(), e.owner(),
                e.outcomes(), declared, skippedKeys, e.endpointS256(), e.endpointOrigin()), syncId, at, this::stored);
        notes.addAll(r.notes);
        write(r, syncId, at);
        IntentCapabilitySyncEntity sync = sync(e.tenant(), e.protocol(), e.owner(), e.trigger().name(), e.sequence(),
                e.listedAt(), at, syncId)
                .outcomes(e.outcomesText())
                .newCount(r.newCount)
                .changedCount(r.changedCount)
                .redeclaredCount(r.redeclaredCount)
                .returnedCount(r.returnedCount)
                .goneCount(r.goneCount)
                .unchangedCount(r.unchangedCount)
                .skippedCount(r.skippedCount)
                .endpointS256(e.endpointS256())
                .endpointOrigin(e.endpointOrigin())
                .agreedVersion(e.agreedVersion())
                .declaredVersion(e.declaredVersion())
                .signatureStatus(e.signatureStatus())
                .applied(true)
                .notes(notes.isEmpty() ? null : KnownSecrets.mask(String.join("; ", notes)))
                .build();
        em.persist(sync);
        return summary(syncId, true, r, e.outcomesText());
    }

    /** Keeps only the sync row of a listing older than one already kept: nothing else changes. */
    Summary recordLate(CapabilitySyncEvent e, Instant now) {
        UUID syncId = UUID.randomUUID();
        IntentCapabilitySyncEntity sync = sync(e.tenant(), e.protocol(), e.owner(), e.trigger().name(), e.sequence(),
                e.listedAt(), utc(now), syncId)
                .outcomes(e.outcomesText())
                .endpointS256(e.endpointS256())
                .endpointOrigin(e.endpointOrigin())
                .agreedVersion(e.agreedVersion())
                .declaredVersion(e.declaredVersion())
                .signatureStatus(e.signatureStatus())
                .applied(false)
                .notes(LATE)
                .build();
        em.persist(sync);
        return summary(syncId, false, new SnapshotDiff.Result(), e.outcomesText());
    }

    /**
     * The owner was removed (by an admin, or found gone by the nightly check): every row of it becomes REMOVED, with one
     * event each and one sync row that keeps what removed it.
     */
    Summary remove(CapabilityOwnerRemovedEvent e, Instant now) {
        UUID syncId = UUID.randomUUID();
        LocalDateTime at = utc(now);
        List<IntentCapabilitySnapshotEntity> rows =
                snapshots.findByWsTenantNameAndProtocolAndOwnerName(e.tenant(), e.protocol(), e.owner());
        SnapshotDiff.Result r = SnapshotDiff.remove(rows, e.tenant(), e.protocol(), e.owner(), syncId, at);
        write(r, syncId, at);
        IntentCapabilitySyncEntity sync = sync(e.tenant(), e.protocol(), e.owner(), e.trigger().name(), e.sequence(),
                e.removedAt(), at, syncId)
                .removedCount(r.removedCount)
                .applied(true)
                .build();
        em.persist(sync);
        return summary(syncId, true, r, null);
    }

    private void write(SnapshotDiff.Result r, UUID syncId, LocalDateTime at) {
        for (IntentCapabilitySnapshotEntity row : r.inserted) {
            em.persist(row);
        }
        // the touched rows were read in this transaction, so their changes are written when it commits
        for (SnapshotDiff.NewDefinition nd : r.definitions) {
            SnapshotDiff.Declared d = nd.declared();
            DeclaredCapability item = d.item();
            definitions.insertIfAbsent(UUID.randomUUID(), nd.row().getId(), item.pin(), item.format().tag(),
                    item.declaredS256(), d.definitionText(), d.declaredText(), d.signatureSummary(), at, syncId);
        }
        for (IntentCapabilityEventEntity event : r.events) {
            em.persist(event);
        }
    }

    /** The kept texts of a row's current version. */
    private SnapshotDiff.Stored stored(IntentCapabilitySnapshotEntity row) {
        return definitions.findBySnapshotIdAndDeclaredS256(row.getId(), row.getDeclaredS256())
                .map(d -> new SnapshotDiff.Stored(d.getDefinitionText(), d.getDeclaredText()))
                .orElse(null);
    }

    /**
     * The texts kept for one item: its standard form (none past 1 MiB) and, for a server, its name, title, version
     * and instructions (cut to 64 KiB); for an agent's card, its definition with the version and the signatures' headers
     * beside it, so a new version reads as such; each with every configured credential removed. The notes say what was
     * done. A card's signature headers and status are also kept on their own.
     */
    static SnapshotDiff.Declared prepare(DeclaredCapability item, Set<String> notes) {
        String text = item.definitionText();
        String kept = null;
        if (text != null && utf8Length(text) > MAX_DEFINITION_BYTES) {
            notes.add(TOO_LARGE);
        } else if (text != null) {
            kept = KnownSecrets.mask(text);
            if (!kept.equals(text)) {
                notes.add(CREDENTIAL_REMOVED);
            }
        }
        String declaredText = null;
        String signatureSummary = null;
        if ("SERVER".equals(item.kind())) {
            String raw = serverText(item, notes);
            declaredText = KnownSecrets.mask(raw);
            if (!declaredText.equals(raw)) {
                notes.add(CREDENTIAL_REMOVED);
            }
        } else if ("CARD".equals(item.kind()) && item.recorded() != null) {
            String raw = cardText(item);
            if (utf8Length(raw) <= MAX_DEFINITION_BYTES) {
                declaredText = KnownSecrets.mask(raw);
                if (!declaredText.equals(raw)) {
                    notes.add(CREDENTIAL_REMOVED);
                }
            }
            signatureSummary = KnownSecrets.mask(signatureSummary(item));
        }
        return new SnapshotDiff.Declared(item, kept, declaredText, signatureSummary);
    }

    /** An agent's card as an admin reads it: its definition, then its version and its signatures' headers. */
    private static String cardText(DeclaredCapability item) {
        ObjectNode t = item.definition().deepCopy();
        copy(t, "version", item.recorded().get("version"));
        copy(t, "signatureStatus", item.recorded().get("signatureStatus"));
        copy(t, "signatures", item.recorded().get("signatures"));
        return t.toString();
    }

    /** A card's signature status and each signature's protected header (alg, kid, typ, jku); nothing verified. */
    private static String signatureSummary(DeclaredCapability item) {
        ObjectNode t = JSON.createObjectNode();
        copy(t, "signatureStatus", item.recorded().get("signatureStatus"));
        copy(t, "signatures", item.recorded().get("signatures"));
        return t.toString();
    }

    /** A server's declaration as an admin reads it: name, title, version and instructions (cut to 64 KiB). */
    private static String serverText(DeclaredCapability item, Set<String> notes) {
        ObjectNode t = JSON.createObjectNode();
        JsonNode info = item.definition().get("serverInfo");
        copy(t, "name", info == null ? null : info.get("name"));
        copy(t, "title", info == null ? null : info.get("title"));
        JsonNode recorded = item.recorded() == null ? null : item.recorded().get("serverInfo");
        copy(t, "version", recorded == null ? null : recorded.get("version"));
        JsonNode instructions = item.definition().get("instructions");
        if (instructions != null && instructions.isTextual()) {
            String all = instructions.asText();
            String cut = cutUtf8(all, MAX_INSTRUCTIONS_BYTES);
            if (cut.length() < all.length()) {
                notes.add(INSTRUCTIONS_CUT);
            }
            t.put("instructions", cut);
        }
        return t.toString();
    }

    private static void copy(ObjectNode target, String name, JsonNode value) {
        if (value != null && !value.isNull()) {
            target.set(name, value);
        }
    }

    /** The longest start of the text whose UTF-8 form fits in the given bytes, never splitting a character. */
    static String cutUtf8(String text, int maxBytes) {
        int bytes = 0;
        int i = 0;
        while (i < text.length()) {
            int cp = text.codePointAt(i);
            int size = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
            if (bytes + size > maxBytes) {
                return text.substring(0, i);
            }
            bytes += size;
            i += Character.charCount(cp);
        }
        return text;
    }

    private static int utf8Length(String text) {
        return text.getBytes(StandardCharsets.UTF_8).length;
    }

    private static IntentCapabilitySyncEntity.IntentCapabilitySyncEntityBuilder sync(String tenant, String protocol,
                                                                                     String owner, String trigger,
                                                                                     long sequence, Instant listedAt,
                                                                                     LocalDateTime appliedAt,
                                                                                     UUID syncId) {
        return IntentCapabilitySyncEntity.builder()
                .id(syncId)
                .wsTenantName(tenant)
                .protocol(protocol)
                .ownerName(owner)
                .trigger(trigger)
                .listingSeq(sequence)
                .listedAt(listedAt == null ? appliedAt : utc(listedAt))
                .appliedAt(appliedAt);
    }

    private static Summary summary(UUID syncId, boolean applied, SnapshotDiff.Result r, String outcomes) {
        return new Summary(syncId, applied, r.events.size(), r.newCount, r.changedCount, r.redeclaredCount,
                r.returnedCount, r.goneCount, r.removedCount, r.unchangedCount, r.skippedCount, outcomes);
    }

    static LocalDateTime utc(Instant at) {
        return LocalDateTime.ofInstant(at, ZoneOffset.UTC);
    }
}
