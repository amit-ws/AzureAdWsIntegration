package com.ws.wsAgenticSecurityGateway.capabilityRegistry.event;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * One listing of what a tool server or an agent declares, with a fingerprint per item, published after the registry
 * has learned it. Protocol code builds it; the intent setup keeps it. It never carries a credential: the endpoint is
 * its digest and origin only.
 *
 * @param tenant          the tenant the owner belongs to
 * @param protocol        MCP or A2A
 * @param owner           the server's or agent's configured name
 * @param agentId         the agent's id (A2A); null for MCP
 * @param trigger         what caused the listing
 * @param sequence        the listing's place in this process (ListingSequence), compared in memory only
 * @param listedAt        when the listing completed
 * @param outcomes        how each kind's listing ended, in a fixed order
 * @param items           the declared items with their pins, for the kinds that completed
 * @param skipped         items that couldn't be put in standard form, so their rows are left exactly as they are
 * @param notes           fixed plain phrases about the listing
 * @param endpointS256    the digest of the owner's normalized address, or null when it can't be read
 * @param endpointOrigin  the address's origin, for display
 * @param agreedVersion   the protocol version agreed at connect (MCP)
 * @param declaredVersion the protocol version the card declares (A2A)
 * @param signatureStatus the card's signature summary (A2A)
 */
public record CapabilitySyncEvent(String tenant, String protocol, String owner, String agentId, Trigger trigger,
                                  long sequence, Instant listedAt, Map<String, ListingOutcome> outcomes,
                                  List<DeclaredCapability> items, List<Skipped> skipped, List<String> notes,
                                  String endpointS256, String endpointOrigin, String agreedVersion,
                                  String declaredVersion, String signatureStatus) {

    /** Noted on a listing with an item that couldn't be fingerprinted. */
    public static final String NOT_FINGERPRINTED =
            "A declaration couldn't be put in standard form, so it wasn't fingerprinted.";

    /**
     * What caused a listing. NIGHTLY and CHECK_AGAIN are kept for the scheduled checks to come. RECONNECT is the
     * gateway's own reconnect after it lost a tool server (engine plan Step 50).
     */
    public enum Trigger {
        CONNECT, SERVER_NOTICE, STARTUP, ADMIN_ADD, ADMIN_IMPORT, ADMIN_REMOVE, NIGHTLY, CHECK_AGAIN, RECONNECT,
        /** The gateway read an agent's card again by itself, after an earlier read failed (engine Step 40). */
        RETRY,
        /** The nightly check found the server's or agent's settings gone and marked what it declared removed. */
        NIGHTLY_REMOVE
    }

    /** An item left out of the listing's fingerprints, by kind and key. */
    public record Skipped(String kind, String upstreamKey) {
    }

    public CapabilitySyncEvent {
        outcomes = Collections.unmodifiableMap(new LinkedHashMap<>(outcomes));
        items = List.copyOf(items);
        skipped = List.copyOf(skipped);
        List<String> allNotes = new ArrayList<>(notes);
        if (!skipped.isEmpty() && !allNotes.contains(NOT_FINGERPRINTED)) {
            allNotes.add(NOT_FINGERPRINTED);
        }
        notes = List.copyOf(allNotes);
    }

    /** The outcomes as the sync record keeps them, for example "TOOL=COMPLETED:133;PROMPT=NOT_OFFERED". */
    public String outcomesText() {
        return outcomes.entrySet().stream().map(e -> e.getKey() + "=" + e.getValue().text())
                .collect(Collectors.joining(";"));
    }
}
