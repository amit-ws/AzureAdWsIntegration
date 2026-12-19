package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.pin;

import com.fasterxml.jackson.core.JsonParseException;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.PinFormat;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Projection;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aCapabilityRegistrar;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.CardSignature;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.pin.McpDefinitions;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What an agent declares, as the gateway reads it: the card's own JSON (as fetched, or as posted, before any default
 * is filled in), projected into the released formats, each with its pin.
 *
 * <ul>
 *   <li><b>a2a.card/1</b> (key "card"): every top-level member except signatures, skills and version. Recorded beside
 *       the pin: the version, each signature's protected header (alg, kid, typ, jku) and what the signature check
 *       found ({@link CardSignature}: VERIFIED, UNSIGNED, UNVERIFIABLE or BAD, with its reason, and for a verified card
 *       the thumbprints of the keys that signed it). Without a check (a card pinned offline) the status reads as it
 *       did before signatures were checked: UNSIGNED, SIGNED_NOT_CHECKED or SIGNATURE_UNREADABLE.</li>
 *   <li><b>a2a.skill/1</b> (key = the skill's id): id, name, description, tags, examples, the effective inputModes and
 *       outputModes (the skill's own when declared, else the card's defaults) and the effective security (the skill's
 *       securityRequirements or security, else the card's, as declared). For a card whose signature the gateway
 *       verified, also signedBy: the thumbprints of the keys that signed it, so a card newly signed, signed by another
 *       key or no longer verified gives its skills new versions, which go back to review (engine plan Step 40). An
 *       unsigned card, or one whose signature can't be verified, adds nothing, so its pins stay as they were.</li>
 * </ul>
 *
 * <p>The same empty rule as MCP's applies at every named member. The agent's name in the gateway and the address the
 * card was read from are never part of a definition, so the same card gives the same pins wherever it's served.
 */
public final class A2aDefinitions {

    /** A card whose JSON can't be read as one object. */
    public static class UnreadableCard extends IllegalArgumentException {
        public UnreadableCard(String message) {
            super(message);
        }
    }

    /** A card whose JSON names a member twice: readers could disagree on its meaning, so it isn't pinned. */
    public static class NamesRepeated extends UnreadableCard {
        public NamesRepeated() {
            super("The agent's card names a member more than once, so it wasn't pinned.");
        }
    }

    public static final String CARD_KEY = "card";
    public static final String UNSIGNED = "UNSIGNED";
    public static final String SIGNED_NOT_CHECKED = "SIGNED_NOT_CHECKED";
    public static final String SIGNATURE_UNREADABLE = "SIGNATURE_UNREADABLE";

    private static final int HEADER_VALUE_MOST = 256;
    private static final Set<String> NOT_PINNED = Set.of("signatures", "skills", "version");
    private static final List<String> HEADER_NAMES = List.of("alg", "kid", "typ", "jku");
    private static final ObjectMapper STRICT = JsonMapper.builder()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();
    private static final ObjectMapper PLAIN = JsonMapper.builder().build();
    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    private A2aDefinitions() {
    }

    /** Reads a card's raw text (a member named twice anywhere throws {@link NamesRepeated}) and projects it. */
    public static Projection of(String agentName, String rawCard) {
        return of(agentName, read(rawCard));
    }

    /** Reads a card's raw text strictly: one JSON object, no member named twice. */
    public static ObjectNode read(String rawCard) {
        if (rawCard == null) {
            throw new UnreadableCard("The agent's card couldn't be read.");
        }
        JsonNode node;
        try {
            node = STRICT.readTree(rawCard);
        } catch (JsonParseException e) {
            if (e.getMessage() != null && e.getMessage().startsWith("Duplicate field")) {
                throw new NamesRepeated();
            }
            throw new UnreadableCard("The agent's card couldn't be read.");
        } catch (JsonProcessingException e) {
            throw new UnreadableCard("The agent's card couldn't be read.");
        }
        if (node == null || !node.isObject()) {
            throw new UnreadableCard("The agent's card couldn't be read.");
        }
        return (ObjectNode) node;
    }

    /** Projects an already-read card whose signature wasn't checked (a card pinned offline). */
    public static Projection of(String agentName, ObjectNode card) {
        return of(agentName, card, null);
    }

    /**
     * Projects an already-read card: the CARD row first, then one SKILL row per skill id. {@code signature} is what the
     * signature check found, or null when none was made.
     */
    public static Projection of(String agentName, ObjectNode card, CardSignature signature) {
        List<DeclaredCapability> items = new ArrayList<>();
        List<String> skipped = new ArrayList<>();
        List<String> notes = new ArrayList<>();
        try {
            items.add(DeclaredCapability.of(PinFormat.A2A_CARD, CARD_KEY, null, card(card), recorded(card, signature)));
        } catch (IllegalArgumentException e) {
            skipped.add(CARD_KEY);
        }
        McpDefinitions.Listing skills = new McpDefinitions.Listing();
        JsonNode list = card.get("skills");
        if (list != null && list.isArray()) {
            for (JsonNode skill : list) {
                JsonNode id = skill == null ? null : skill.get("id");
                if (skill == null || !skill.isObject() || id == null || !id.isTextual() || id.textValue().isEmpty()) {
                    notes.add("A skill without an id was left out.");
                    continue;
                }
                String key = id.textValue();
                skills.add(key, () -> DeclaredCapability.of(PinFormat.A2A_SKILL, key,
                        A2aCapabilityRegistrar.publicName(agentName, key), skill((ObjectNode) skill, card, signature),
                        null));
            }
        }
        Projection listed = skills.projection();
        items.addAll(listed.items());
        skipped.addAll(listed.skipped());
        notes.addAll(listed.notes());
        return new Projection(items, skipped, notes);
    }

    /** The CARD definition: every top-level member except signatures, skills and version, under the empty rule. */
    static ObjectNode card(ObjectNode card) {
        ObjectNode d = NODES.objectNode();
        for (Iterator<Map.Entry<String, JsonNode>> it = card.fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> member = it.next();
            if (!NOT_PINNED.contains(member.getKey())) {
                Pins.member(d, member.getKey(), member.getValue());
            }
        }
        return d;
    }

    /** What is recorded beside the CARD pin with no signature check: the version, the headers, the old status. */
    static ObjectNode recorded(ObjectNode card) {
        return recorded(card, null);
    }

    /**
     * What is recorded beside the CARD pin: the version, the signatures' protected headers, and what the signature
     * check found (its status and reason, and for a verified card the keys' thumbprints). With no check, the status
     * says only whether the card is signed.
     */
    static ObjectNode recorded(ObjectNode card, CardSignature signature) {
        ObjectNode r = NODES.objectNode();
        Pins.member(r, "version", card.get("version"));
        JsonNode signatures = card.get("signatures");
        String status = UNSIGNED;
        if (signatures != null && !signatures.isArray() && !signatures.isNull()) {
            status = SIGNATURE_UNREADABLE;
        } else if (signatures != null && !signatures.isEmpty()) {
            status = SIGNED_NOT_CHECKED;
            ArrayNode headers = NODES.arrayNode();
            for (JsonNode one : signatures) {
                ObjectNode header = protectedHeader(one);
                if (header == null) {
                    status = SIGNATURE_UNREADABLE;
                    headers.addNull();
                } else {
                    headers.add(header);
                }
            }
            r.set("signatures", headers);
        }
        r.put("signatureStatus", signature == null ? status : signature.status().name());
        if (signature != null) {
            String reason = signature.reason();
            if (reason != null) {
                r.put("signatureReason", reason.length() > HEADER_VALUE_MOST ? reason.substring(0, HEADER_VALUE_MOST)
                        : reason);
            }
            if (signature.verified() && !signature.signedBy().isEmpty()) {
                r.set("signedBy", signedBy(signature));
            }
        }
        return r;
    }

    private static ArrayNode signedBy(CardSignature signature) {
        ArrayNode by = NODES.arrayNode();
        signature.signedBy().forEach(by::add);
        return by;
    }

    /** One signature's decoded protected header (alg, kid, typ, jku, each cut to 256 characters), or null. */
    static ObjectNode protectedHeader(JsonNode signature) {
        JsonNode encoded = signature == null ? null : signature.get("protected");
        if (encoded == null || !encoded.isTextual()) {
            return null;
        }
        JsonNode header;
        try {
            byte[] raw = Base64.getUrlDecoder().decode(encoded.textValue().replace("=", ""));
            header = PLAIN.readTree(new String(raw, StandardCharsets.UTF_8));
        } catch (IllegalArgumentException | JsonProcessingException e) {
            return null;
        }
        if (header == null || !header.isObject()) {
            return null;
        }
        ObjectNode kept = NODES.objectNode();
        for (String name : HEADER_NAMES) {
            JsonNode value = header.get(name);
            if (value != null && value.isTextual()) {
                String text = value.textValue();
                kept.put(name, text.length() > HEADER_VALUE_MOST ? text.substring(0, HEADER_VALUE_MOST) : text);
            }
        }
        return kept;
    }

    /** One SKILL definition, with no signature check. */
    static ObjectNode skill(ObjectNode skill, ObjectNode card) {
        return skill(skill, card, null);
    }

    /**
     * One SKILL definition, with the card's defaults standing in where the skill declares none, and for a verified
     * card the thumbprints of the keys that signed it.
     */
    static ObjectNode skill(ObjectNode skill, ObjectNode card, CardSignature signature) {
        ObjectNode d = NODES.objectNode();
        Pins.member(d, "id", skill.get("id"));
        Pins.member(d, "name", skill.get("name"));
        Pins.member(d, "description", skill.get("description"));
        Pins.member(d, "tags", skill.get("tags"));
        Pins.member(d, "examples", skill.get("examples"));
        Pins.member(d, "inputModes", first(skill.get("inputModes"), card.get("defaultInputModes")));
        Pins.member(d, "outputModes", first(skill.get("outputModes"), card.get("defaultOutputModes")));
        Pins.member(d, "security", first(skill.get("securityRequirements"), skill.get("security"),
                card.get("securityRequirements"), card.get("security")));
        if (signature != null && signature.verified() && !signature.signedBy().isEmpty()) {
            Pins.member(d, "signedBy", signedBy(signature));
        }
        return d;
    }

    private static JsonNode first(JsonNode... values) {
        for (JsonNode v : values) {
            if (Pins.isDeclared(v)) {
                return v;
            }
        }
        return null;
    }
}
