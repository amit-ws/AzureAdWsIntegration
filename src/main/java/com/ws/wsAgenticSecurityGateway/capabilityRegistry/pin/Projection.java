package com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin;

import java.util.List;

/**
 * What one listing projects to: the items with their pins, the keys of items that couldn't be fingerprinted (each
 * skipped on its own, so the others still count), and notes, such as a key listed twice (the last one wins).
 *
 * @param items   the projected items, one per key, in the listing's sequence of first appearance
 * @param skipped keys of items with no standard form (a number that isn't finite, a lone surrogate)
 * @param notes   plain notes on the listing; the only declared text they hold is an item's key
 */
public record Projection(List<DeclaredCapability> items, List<String> skipped, List<String> notes) {

    public Projection {
        items = List.copyOf(items);
        skipped = List.copyOf(skipped);
        notes = List.copyOf(notes);
    }
}
