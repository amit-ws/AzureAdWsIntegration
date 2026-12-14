package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Labels for tests (engine M3): a label store a test fills by hand, read the same way the gateway reads the real one
 * (by tenant, then by registration key or published name). A label put without a tenant applies to every tenant with
 * a name; a step with no tenant gets no label, as in the gateway.
 */
public final class TestLabels {

    private TestLabels() {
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
        private final AtomicInteger reads = new AtomicInteger();

        private final LabelStore store = new LabelStore(null, null, null, null) {
            @Override
            public TenantLabels deciding(String tenant) {
                reads.incrementAndGet();
                if (tenant == null || tenant.isBlank()) {
                    return TenantLabels.EMPTY;
                }
                List<StoredLabel> out = new ArrayList<>();
                for (StoredLabel s : labels) {
                    if ((s.tenant() == null || s.tenant().equals(tenant)) && s.status().applies()) {
                        out.add(forTenant(s, tenant));
                    }
                }
                return new TenantLabels(out, System.nanoTime());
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
                    s.approvedBy(), s.approvedAt(), s.reason());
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
            labels.removeIf(s -> java.util.Objects.equals(s.tenant(), tenant) && s.owner().equals(owner)
                    && s.key().equals(key) && s.label().type() == label.type());
            boolean approved = status == LabelStatus.APPROVED || status == LabelStatus.STALE;
            StoredLabel s = new StoredLabel(UUID.randomUUID(), tenant,
                    label.type() == CapabilityType.SKILL ? "A2A" : "MCP", owner, key, 1, status, tier, label,
                    label.type() == CapabilityType.SKILL ? "a2a.skill/1" : "mcp.tool/1", pin, source,
                    approved ? approvedBy : null, approved ? Instant.parse("2026-12-14T00:00:00Z") : null, reason);
            labels.add(s);
            return s;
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

        private static LabelRiskTier tier(ToolLabel label) {
            return label.effect() == ToolEffect.READ ? LabelRiskTier.NONE : LabelRiskTier.HIGH;
        }
    }
}
