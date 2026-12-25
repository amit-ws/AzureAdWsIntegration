package com.ws.wsAgenticSecurityGateway.intent.kind;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackKinds;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The kinds of value of a config pack on the class path, for tests (build order step 61): every kind and request form
 * of the pack as if an admin had approved them all, in UTC, worked out exactly as a door's kinds are. Tests that read
 * requests the way the finance demo does use {@link #finance()}, built from the pack the gateway ships, so a change to
 * that pack shows up in them.
 */
public final class TestKinds {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Map<String, DoorKinds> PACKS = new ConcurrentHashMap<>();

    /** The finance demo's config pack, as the gateway ships it. */
    public static final String FINANCE = "intent/packs/finance/pack.json";
    /** The support config pack, as the gateway ships it: records told apart by how they begin (step 113). */
    public static final String SUPPORT = "intent/packs/support/pack.json";
    /** The support desk test pack: tickets, sums of money, customers' email addresses. */
    public static final String SUPPORT_DESK = "intent/testpacks/support-desk/pack.json";
    /** The travel desk test pack: a kind of every format. */
    public static final String TRAVEL_DESK = "intent/testpacks/travel-desk/pack.json";
    /** The airline desk test pack (build order step 84): gate changes and notices to a flight's crew or passengers. */
    public static final String AIRLINE_DESK = "intent/testpacks/airline-desk/pack.json";

    private TestKinds() {
    }

    /** The finance demo's kinds: companies, numbers of shares and email addresses. */
    public static DoorKinds finance() {
        return of(FINANCE);
    }

    /** Every door has the finance demo's kinds. */
    public static ValueKinds financeEverywhere() {
        return ValueKinds.always(finance());
    }

    /** The support pack's kinds: support records, sums of money, who a reply goes to. */
    public static DoorKinds support() {
        return of(SUPPORT);
    }

    /** The support desk test pack's kinds. */
    public static DoorKinds supportDesk() {
        return of(SUPPORT_DESK);
    }

    /** The travel desk test pack's kinds. */
    public static DoorKinds travelDesk() {
        return of(TRAVEL_DESK);
    }

    /** The airline desk test pack's kinds. */
    public static DoorKinds airlineDesk() {
        return of(AIRLINE_DESK);
    }

    /** One kind of a pack on the class path, by key. */
    public static ValueKind kind(String resource, String key) {
        ValueKind k = of(resource).kind(key).orElse(null);
        if (k == null) {
            throw new IllegalArgumentException(resource + " has no kind " + key);
        }
        return k;
    }

    /** A pack's kinds from a file on the class path, every item as if in force. */
    public static DoorKinds of(String resource) {
        return PACKS.computeIfAbsent(resource, TestKinds::read);
    }

    private static DoorKinds read(String resource) {
        JsonNode root;
        try (InputStream in = TestKinds.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalArgumentException("No pack at " + resource);
            }
            root = MAPPER.readTree(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        Map<String, ValueKind> byKey = new LinkedHashMap<>();
        List<JsonNode> forms = new ArrayList<>();
        List<JsonNode> aliases = new ArrayList<>();
        List<JsonNode> actions = new ArrayList<>();
        for (JsonNode item : root.path("items")) {
            String section = item.path("section").asText();
            if ("KIND".equals(section)) {
                String key = item.path("key").asText();
                byKey.put(key, PackKinds.kind(key, item.path("title").asText(), item.path("body")));
            } else if ("FORM".equals(section)) {
                forms.add(item.path("body"));
            } else if ("ALIAS".equals(section)) {
                aliases.add(item.path("body"));
            } else if ("ACTION".equals(section)) {
                actions.add(item.path("body"));
            }
        }
        // Build order step 78: the pack's aliases, as the gateway reads those in force; step 79: its directions.
        return PackKinds.doorKinds(byKey, forms, root.path("pack").asText())
                .withAliases(PackKinds.aliases(byKey, aliases)).withDirections(PackKinds.directions(actions));
    }
}
