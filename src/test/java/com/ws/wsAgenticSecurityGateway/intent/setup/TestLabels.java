package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.EndpointFingerprint;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Labels for tests (engine M3): a label store a test fills by hand, read the same way the gateway reads the real one
 * (by tenant, then by registration key or published name). A label put without a tenant applies to every tenant with
 * a name; a step with no tenant gets no label, as in the gateway.
 *
 * <p>Addresses (build order step 35): each server or agent is at {@link #address(String)} unless a test moves it
 * ({@link Fake#moveTo}), and each label is bound to the address its server is at when it is put, unless put at
 * another ({@link Fake#putAt}).
 */
public final class TestLabels {

    private TestLabels() {
    }

    /** Where a test's server or agent is reached, as an address fingerprint, unless a test moves it. */
    public static String address(String owner) {
        return EndpointFingerprint.of(url(owner)).s256();
    }

    /** The origin shown for {@link #address(String)}. */
    public static String origin(String owner) {
        return EndpointFingerprint.of(url(owner)).origin();
    }

    /** A test server's address for any owner name: a host made of its letters and digits, the name itself in the path. */
    private static String url(String owner) {
        String host = owner.toLowerCase(java.util.Locale.ROOT).replaceAll("[^a-z0-9]+", "-").replaceAll("^-+|-+$", "");
        return "https://" + (host.isEmpty() ? "x" : host) + ".tools.test/"
                + java.net.URLEncoder.encode(owner, java.nio.charset.StandardCharsets.UTF_8) + "/mcp";
    }

    /** A fresh, empty set of labels. */
    public static Fake fake() {
        return new Fake();
    }

    /** The finance reference pack's labels, approved for every tenant, under their real servers and agents. */
    public static Fake financePack() {
        return financePackFor(null);
    }

    /**
     * The finance reference pack's labels, approved for one tenant (every tenant when null) by the automatic
     * development setup, as the gateway installs them.
     */
    public static Fake financePackFor(String tenant) {
        Fake f = new Fake();
        LabelPack pack = LabelPack.load(LabelPack.FINANCE);
        for (LabelPack.PackLabel p : pack.labels()) {
            f.add(tenant, p.owner(), p.key(), p.label(), LabelStatus.APPROVED, p.riskTier(), p.pin(), pack.source(),
                    DevSeed.ACTOR, "Written in the " + pack.displayName() + " for the exact version the gateway sees.");
        }
        return f;
    }

    /** A label store whose labels a test sets. Safe to change between steps. */
    public static final class Fake {

        private final List<StoredLabel> labels = new CopyOnWriteArrayList<>();
        private final Map<String, String> moved = new ConcurrentHashMap<>();
        private final java.util.Set<String> unclear = ConcurrentHashMap.newKeySet();
        private final AtomicInteger reads = new AtomicInteger();

        private final LabelStore store = new LabelStore(null, null, null, null, null) {
            @Override
            public TenantLabels deciding(String tenant) {
                reads.incrementAndGet();
                if (tenant == null || tenant.isBlank()) {
                    return TenantLabels.EMPTY;
                }
                List<StoredLabel> out = new ArrayList<>();
                List<StoredLabel> changed = new ArrayList<>();
                Map<String, String> kept = new HashMap<>();
                for (StoredLabel s : labels) {
                    if (s.tenant() == null || s.tenant().equals(tenant)) {
                        // As the real store splits them (build order step 41): a Stale label decides only while its
                        // tool's wording alone changed; otherwise it says the tool changed.
                        if (s.decides()) {
                            out.add(forTenant(s, tenant));
                        } else if (s.changedSinceApproval()) {
                            changed.add(forTenant(s, tenant));
                        }
                    }
                    kept.put(TenantLabels.ownerKey(s.protocol(), s.owner()), where(s.protocol(), s.owner()));
                }
                moved.forEach((k, a) -> kept.put(k, a));
                unclear.forEach(kept::remove);
                return new TenantLabels(out, changed, kept, System.nanoTime());
            }

            @Override
            public List<StoredLabel> all(String tenant) {
                List<StoredLabel> out = new ArrayList<>();
                for (StoredLabel s : labels) {
                    if (tenant != null && (s.tenant() == null || s.tenant().equals(tenant))) {
                        out.add(forTenant(s, tenant));
                    }
                }
                out.sort(SORTING);
                return out;
            }

            @Override
            public Optional<StoredLabel> find(String tenant, UUID id) {
                return all(tenant).stream().filter(s -> s.id().equals(id)).findFirst();
            }

            @Override
            public List<IntentReviewEventEntity> history(String tenant, UUID id) {
                return List.of();
            }
        };

        private static StoredLabel forTenant(StoredLabel s, String tenant) {
            return s.tenant() != null ? s : new StoredLabel(s.id(), tenant, s.protocol(), s.owner(), s.key(),
                    s.version(), s.status(), s.riskTier(), s.label(), s.pinFormat(), s.pin(), s.source(),
                    s.approvedBy(), s.approvedAt(), s.reason(), s.endpointS256(), s.endpointOrigin(), s.changeKind(),
                    s.changedParts());
        }

        /** A Stale label here is one whose tool's wording alone changed (it still decides), unless a test says how. */
        private static String kindFor(LabelStatus status) {
            return status == LabelStatus.STALE ? StoredLabel.WORDING : null;
        }

        /** Where the server or agent is now: where a test moved it, else {@link #address(String)}. */
        private String where(String protocol, String owner) {
            return moved.getOrDefault(LabelStore.TenantLabels.ownerKey(protocol, owner), address(owner));
        }

        /**
         * Moves a server (MCP) or agent (A2A) to another address: the labels bound to its old address stay, and apply
         * again only if it moves back.
         */
        public Fake moveTo(String protocol, String owner, String address) {
            moved.put(LabelStore.TenantLabels.ownerKey(protocol, owner), address);
            return this;
        }

        /** The server's kept rows show no one address (two, or none), as when it moved between two listings. */
        public Fake unclear(String protocol, String owner) {
            unclear.add(LabelStore.TenantLabels.ownerKey(protocol, owner));
            return this;
        }

        /** An approved label for every tenant, bound to a given address (where its server may or may not be now). */
        public StoredLabel putAt(String owner, String key, ToolLabel label, String address) {
            String protocol = label.type() == CapabilityType.SKILL ? "A2A" : "MCP";
            labels.removeIf(x -> x.tenant() == null && x.owner().equals(owner) && x.key().equals(key)
                    && x.label().type() == label.type() && java.util.Objects.equals(x.endpointS256(), address));
            StoredLabel at = new StoredLabel(UUID.randomUUID(), null, protocol, owner, key, 1, LabelStatus.APPROVED,
                    tier(label), label, label.type() == CapabilityType.SKILL ? "a2a.skill/1" : "mcp.tool/1", null,
                    "pack:test/1", "Test", Instant.parse("2026-12-14T00:00:00Z"), "test label", address,
                    "https://elsewhere.test");
            labels.add(at);
            return at;
        }

        /** An approved label for every tenant, under the server or agent and name its published name splits into. */
        public Fake put(ToolLabel label) {
            String name = label.name();
            char sep = label.type() == CapabilityType.SKILL ? '.' : '_';
            int at = name.indexOf(sep);
            return put(at > 0 ? name.substring(0, at) : name, at > 0 ? name.substring(at + 1) : name, label);
        }

        /** An approved label for every tenant, for this server or agent and this tool's own name there. */
        public Fake put(String owner, String key, ToolLabel label) {
            add(null, owner, key, label, LabelStatus.APPROVED, tier(label), null, "pack:test/1", "Test", "test label");
            return this;
        }

        /** A label of one tenant, in a given state. */
        public StoredLabel putFor(String tenant, String owner, String key, ToolLabel label, LabelStatus status) {
            return add(tenant, owner, key, label, status, tier(label), null, "pack:test/1",
                    status == LabelStatus.APPROVED ? "Test" : null, "test label");
        }

        StoredLabel add(String tenant, String owner, String key, ToolLabel label, LabelStatus status,
                        LabelRiskTier tier, String pin, String source, String approvedBy, String reason) {
            String protocol = label.type() == CapabilityType.SKILL ? "A2A" : "MCP";
            String address = where(protocol, owner);
            labels.removeIf(s -> java.util.Objects.equals(s.tenant(), tenant) && s.owner().equals(owner)
                    && s.key().equals(key) && s.label().type() == label.type()
                    && java.util.Objects.equals(s.endpointS256(), address));
            boolean approved = status == LabelStatus.APPROVED || status == LabelStatus.STALE;
            StoredLabel s = new StoredLabel(UUID.randomUUID(), tenant, protocol, owner, key, 1, status, tier, label,
                    label.type() == CapabilityType.SKILL ? "a2a.skill/1" : "mcp.tool/1", pin, source,
                    approved ? approvedBy : null, approved ? Instant.parse("2026-12-14T00:00:00Z") : null, reason,
                    address, moved.containsKey(LabelStore.TenantLabels.ownerKey(protocol, owner)) ? "https://elsewhere.test"
                            : origin(owner), kindFor(status), null);
            labels.add(s);
            return s;
        }

        /** The same label at another version or in another state (as a review or the version check changes it). */
        public StoredLabel set(UUID id, int version, LabelStatus status) {
            StoredLabel s = raw(id);
            StoredLabel with = new StoredLabel(s.id(), s.tenant(), s.protocol(), s.owner(), s.key(), version, status,
                    s.riskTier(), s.label(), s.pinFormat(), s.pin(), s.source(), s.approvedBy(), s.approvedAt(),
                    s.reason(), s.endpointS256(), s.endpointOrigin(), kindFor(status), null);
            restore(with);
            return with;
        }

        /**
         * The label made Stale because its tool changed (build order step 41): {@code kind} WORDING (it still decides),
         * CHANGED or UNCLEAR (it decides nothing, and says the tool changed), with the parts that differ.
         */
        public StoredLabel changed(UUID id, String kind, String parts) {
            StoredLabel s = raw(id);
            StoredLabel with = new StoredLabel(s.id(), s.tenant(), s.protocol(), s.owner(), s.key(), s.version(),
                    LabelStatus.STALE, s.riskTier(), s.label(), s.pinFormat(), s.pin(), s.source(), s.approvedBy(),
                    s.approvedAt(), s.reason(), s.endpointS256(), s.endpointOrigin(), kind, parts);
            restore(with);
            return with;
        }

        /** {@link #changed(UUID, String, String)} for the label of this server's or agent's tool or skill. */
        public StoredLabel changed(String owner, String key, String kind, String parts) {
            StoredLabel s = labels.stream().filter(x -> x.owner().equals(owner) && x.key().equals(key)).findFirst()
                    .orElseThrow();
            return changed(s.id(), kind, parts);
        }

        /**
         * The label of this server's or agent's tool with these inputs given roles, and these fixed values, on top of
         * its own (build order step 83), as a review that says what each input is for leaves it.
         */
        public StoredLabel reviewed(String owner, String key, Map<String, LabelRole> roles, Map<String, String> fixed) {
            StoredLabel s = labels.stream().filter(x -> x.owner().equals(owner) && x.key().equals(key)).findFirst()
                    .orElseThrow();
            Map<String, LabelRole> inputs = new TreeMap<>(s.label().inputs());
            inputs.putAll(roles);
            Map<String, String> pinned = new TreeMap<>(s.label().pinned());
            pinned.putAll(fixed);
            StoredLabel with = new StoredLabel(s.id(), s.tenant(), s.protocol(), s.owner(), s.key(), s.version(),
                    s.status(), s.riskTier(), s.label().withInputs(inputs, pinned), s.pinFormat(), s.pin(), s.source(),
                    s.approvedBy(), s.approvedAt(), s.reason(), s.endpointS256(), s.endpointOrigin(), s.changeKind(),
                    s.changedParts());
            restore(with);
            return with;
        }

        /** The label with this id as it is stored here (for every tenant when its tenant is null). */
        public StoredLabel raw(UUID id) {
            return labels.stream().filter(x -> x.id().equals(id)).findFirst().orElseThrow();
        }

        /** Puts a label back, in place of any with its id. */
        public Fake restore(StoredLabel s) {
            labels.removeIf(x -> x.id().equals(s.id()));
            labels.add(s);
            return this;
        }

        /** Takes one label away. */
        public Fake remove(UUID id) {
            labels.removeIf(x -> x.id().equals(id));
            return this;
        }

        /** Takes every label away. */
        public Fake clear() {
            labels.clear();
            return this;
        }

        /** How many times the labels were read. */
        public int reads() {
            return reads.get();
        }

        public LabelStore store() {
            return store;
        }

        /** The label reader the checks use, over these labels, with no registry (steps are read by their name). */
        public ToolLabelCatalog catalog() {
            return new ToolLabelCatalog(store, null);
        }

        /** The label reader the checks use, over these labels and this registry. */
        public ToolLabelCatalog catalog(CapabilityRegistryService registry) {
            return new ToolLabelCatalog(store, registry);
        }

        /**
         * The agent of every skill these labels call a handover, marked as acting only through the gateway (build order
         * step 39) at the address the test reaches it at, as the development setup marks the finance pack's. A test
         * that moves an agent finds it no longer marked, as the gateway does.
         */
        public TrustMarks marksForHandovers() {
            java.util.Set<String> agents = new java.util.HashSet<>();
            for (StoredLabel s : labels) {
                if (s.label().type() == CapabilityType.SKILL && s.label().effect() == ToolEffect.HANDOVER) {
                    agents.add(s.protocol() + "\u0000" + s.owner());
                }
            }
            return marks(agents);
        }

        /** These agents (by name) marked as acting only through the gateway, at the address the test reaches them at. */
        public TrustMarks marks(String... agents) {
            java.util.Set<String> marked = new java.util.HashSet<>();
            for (String a : agents) {
                marked.add("A2A\u0000" + a);
            }
            return marks(marked);
        }

        private TrustMarks marks(java.util.Set<String> marked) {
            ToolLabelCatalog reader = catalog();
            return new TrustMarks(null, null, null, reader, null, null) {
                @Override
                public boolean gatewayOnly(String tenant, String protocol, String owner) {
                    return protocol != null && owner != null && marked.contains(protocol + "\u0000" + owner)
                            && address(owner).equals(reader.addressOf(tenant, protocol, owner));
                }
            };
        }

        private static LabelRiskTier tier(ToolLabel label) {
            return label.effect() == ToolEffect.READ ? LabelRiskTier.NONE : LabelRiskTier.HIGH;
        }
    }
}
