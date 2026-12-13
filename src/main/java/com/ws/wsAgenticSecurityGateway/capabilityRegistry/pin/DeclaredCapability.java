package com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin;

import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * One declared item, as the gateway reads it, with its pin.
 *
 * @param format          the projection format (its kind and protocol follow from it)
 * @param upstreamKey     the item's own key upstream: a tool, prompt or skill name, a resource's uri, a template's
 *                        uriTemplate, or "server" and "card" for the owner's own row
 * @param upstreamKeyS256 s256 of the key's UTF-8 bytes (a resource uri can be longer than an index key)
 * @param publishedName   the name the gateway publishes it under, or null when it publishes none
 * @param definition      the projection the pin is computed from
 * @param definitionText  the standard form of the definition
 * @param pin             the pin
 * @param recorded        what is recorded beside the definition but not pinned, or null
 * @param declaredS256    the digest of definition and recorded together; the pin when nothing is recorded
 */
public record DeclaredCapability(PinFormat format, String upstreamKey, String upstreamKeyS256, String publishedName,
                                 ObjectNode definition, String definitionText, String pin, ObjectNode recorded,
                                 String declaredS256) {

    /** Builds the item and its digests; throws when the definition has no standard form (NaN, a lone surrogate). */
    public static DeclaredCapability of(PinFormat format, String upstreamKey, String publishedName,
                                        ObjectNode definition, ObjectNode recorded) {
        String text = Rfc8785.text(definition);
        return new DeclaredCapability(format, upstreamKey, Pins.s256(upstreamKey), publishedName, definition, text,
                Pins.pin(format, definition), recorded, Pins.declared(format, definition, recorded));
    }

    /** TOOL, PROMPT, RESOURCE, RESOURCE_TEMPLATE, SERVER, SKILL or CARD. */
    public String kind() {
        return format.kind();
    }
}
