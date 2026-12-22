package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.AgentCapabilityProfile;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.AgentCapabilityProfileRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.DeclaredBaseline;
import com.ws.wsAgenticSecurityGateway.intent.setup.DefinitionChange;
import com.ws.wsAgenticSecurityGateway.intent.setup.DevSeed;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentReviewEventEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelPack;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStore;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import org.springframework.stereotype.Component;

import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

/**
 * What a gateway admin sees of the labels (engine plan, build order steps 7 and 34): every label of the admin's own
 * tenant from the label store, in every state, with who approved it, why, its version and the agents that use its
 * tool or skill; each of the tenant's registered tools and skills with its label's state; and which granted tools and
 * skills nobody reviewed, by agent and by capability profile. Read-only and worked out on each read, with the same
 * judgement the checks use ({@link LabelCoverageReport#why}): a tool or skill with no approved label, or with one that
 * no longer fits the tool, is unreviewed.
 *
 * <p>Only the tenant's own labels, servers, agents and profiles are read.
 */
@Component
public class LabelReviewView {

    /** Where labels come from now: the tenant's label store in the gateway's database. */
    static final String SOURCE = "store";
    /** A registered tool or skill with an approved label that fits it. */
    static final String REVIEWED = "reviewed";
    /** No approved label. */
    static final String NONE = "none";
    /** An approved label that no longer fits the tool as it is registered now. */
    static final String MISFIT = "mismatch";

    private final LabelStore store;
    private final LabelCoverageReport coverage;
    private final CapabilityRegistryService registry;
    private final AgentCapabilityFilterService grants;
    private final GatewayAgentRepository agents;
    private final AgentCapabilityProfileRepository profiles;
    private final GatewayServerConfigRepository servers;
    private final DeclaredBaseline baseline;
    private final DevSeed devSeed;
    private final ToolLabelCatalog catalog;

    public LabelReviewView(LabelStore store, LabelCoverageReport coverage, CapabilityRegistryService registry,
                           AgentCapabilityFilterService grants, GatewayAgentRepository agents,
                           AgentCapabilityProfileRepository profiles, GatewayServerConfigRepository servers,
                           DeclaredBaseline baseline, DevSeed devSeed, ToolLabelCatalog catalog) {
        this.store = store;
        this.coverage = coverage;
        this.registry = registry;
        this.grants = grants;
        this.agents = agents;
        this.profiles = profiles;
        this.servers = servers;
        this.baseline = baseline;
        this.devSeed = devSeed;
        this.catalog = catalog;
    }

    /**
     * The labels and the unreviewed tools and skills of one tenant.
     * <ul>
     *   <li>{@code source}: where the labels come from ({@value #SOURCE}); {@code autoApproved}: whether the
     *       automatic development setup approves labels here;</li>
     *   <li>{@code counts}: how many labels are in each state;</li>
     *   <li>{@code labels}: every label of the tenant, tools first, by server or agent and name, with its state,
     *       version, approver, reason, where it came from, the origin of the address it was reviewed at and whether
     *       its server or agent is there now, whether its tool or skill is registered now and fits it, whether its
     *       tool declares another version than the one it was approved for, and the agents granted it;</li>
     *   <li>{@code registered}: every tool and skill of this tenant registered now, by server (an agent's name for a
     *       skill), each {@value #REVIEWED}, {@value #NONE} or {@value #MISFIT}, with its label's effect, state and
     *       version when it has one;</li>
     *   <li>{@code notReviewed}: per agent and per capability profile, the granted tools and skills nobody reviewed,
     *       and how many registered ones nobody reviewed that no agent of this tenant is granted.</li>
     * </ul>
     */
    public Map<String, Object> forTenant(String tenant) {
        Set<String> serverNames = new HashSet<>();
        for (GatewayServerConfigEntity s : servers.findAllByWsTenantNameOrderByServerNameAsc(tenant)) {
            if (s.getServerName() != null) {
                serverNames.add(s.getServerName());
            }
        }
        List<GatewayAgentEntity> tenantAgents = agents.findAllByWsTenantName(tenant);
        Set<String> agentNames = new HashSet<>();
        for (GatewayAgentEntity a : tenantAgents) {
            if (a.getAgentName() != null) {
                agentNames.add(a.getAgentName());
            }
        }

        // The tenant's registered tools and skills: tools of its own servers, skills of its own agents; and its
        // servers' prompts, resources and address templates (build order step 85).
        List<CapabilityDescriptor> own = new ArrayList<>();
        Map<String, CapabilityDescriptor> byPublicName = new HashMap<>();
        Map<String, CapabilityDescriptor> byKey = new HashMap<>();
        for (CapabilityDescriptor d : registry.getAllCapabilities()) {
            CapabilityType type = LabelCoverageReport.typeOf(d);
            if (type == null || d.getPublicName() == null) {
                continue;
            }
            Set<String> owners = type == CapabilityType.SKILL ? agentNames : serverNames;
            if (owners.contains(d.getServerConfigName())) {
                own.add(d);
                byPublicName.put(d.getPublicName(), d);
                byKey.put(key(type, d.getServerConfigName(), ToolLabelCatalog.registeredKey(type, d)), d);
            }
        }
        own.sort(Comparator.comparing((CapabilityDescriptor d) -> Objects.toString(d.getServerConfigName(), ""))
                .thenComparing(d -> Objects.toString(d.getOriginalName(), ""))
                .thenComparing(CapabilityDescriptor::getPublicName));

        // Which of the tenant's agents are granted each tool and skill.
        Map<UUID, Map<String, Set<String>>> byAgent = grants.grantsByAgent();
        Map<String, Set<String>> usedBy = new HashMap<>();
        for (GatewayAgentEntity a : tenantAgents) {
            Map<String, Set<String>> g = a.getId() == null ? null : byAgent.get(a.getId());
            if (g == null || a.getAgentName() == null) {
                continue;
            }
            for (String type : List.of("TOOL", "SKILL", "PROMPT", "RESOURCE")) {
                for (String name : g.getOrDefault(type, Set.of())) {
                    usedBy.computeIfAbsent(type + "\u0000" + name, k -> new TreeSet<>()).add(a.getAgentName());
                }
            }
        }

        List<StoredLabel> all = store.all(tenant);
        // Where each server and agent is now (build order step 35): a label applies only there.
        Map<String, String> whereNow = new HashMap<>();
        for (StoredLabel s : all) {
            whereNow.computeIfAbsent(s.protocol() + "\u0000" + s.owner(),
                    k -> catalog == null ? null : catalog.addressOf(tenant, s.protocol(), s.owner()));
        }
        Map<String, StoredLabel> labelByKey = new HashMap<>();
        for (StoredLabel s : all) {
            if (s.boundTo(whereNow.get(s.protocol() + "\u0000" + s.owner()))) {
                labelByKey.put(key(s.label().type(), s.owner(), s.key()), s);
            }
        }
        Map<UUID, StoredLabel> byId = new HashMap<>();
        for (StoredLabel s : all) {
            byId.put(s.id(), s);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("source", SOURCE);
        out.put("autoApproved", devSeed != null && devSeed.isOn());
        out.put("counts", counts(all));
        Map<UUID, DeclaredBaseline.Changed> changed = baseline.byLabel(tenant, all);
        List<Map<String, Object>> labelRows = new ArrayList<>();
        for (StoredLabel s : all) {
            String now = whereNow.get(s.protocol() + "\u0000" + s.owner());
            labelRows.add(labelRow(s, byKey.get(key(s.label().type(), s.owner(), s.key())), changed, usedBy, now,
                    byId));
        }
        out.put("labels", labelRows);

        List<Map<String, Object>> registered = new ArrayList<>();
        for (CapabilityDescriptor d : own) {
            registered.add(registeredRow(tenant, d, labelByKey));
        }
        out.put("registered", registered);

        Map<String, Object> notReviewed = new LinkedHashMap<>();
        Set<String> granted = new HashSet<>();
        List<Map<String, Object>> agentRows = new ArrayList<>();
        for (GatewayAgentEntity a : sortedAgents(tenantAgents)) {
            Map<String, Set<String>> g = a.getId() == null ? null : byAgent.get(a.getId());
            if (g == null) {
                continue;
            }
            granted.addAll(g.getOrDefault("TOOL", Set.of()));
            granted.addAll(g.getOrDefault("SKILL", Set.of()));
            granted.addAll(g.getOrDefault("PROMPT", Set.of()));
            granted.addAll(g.getOrDefault("RESOURCE", Set.of()));
            Map<String, Object> row = gapRow(tenant, a.getId(), a.getAgentName(), g, byPublicName, labelByKey);
            if (row != null) {
                agentRows.add(row);
            }
        }
        notReviewed.put("agents", agentRows);

        List<Map<String, Object>> profileRows = new ArrayList<>();
        List<AgentCapabilityProfile> tenantProfiles = new ArrayList<>(profiles.findAllByWsTenantName(tenant));
        tenantProfiles.sort(Comparator.comparing(p -> Objects.toString(p.getName(), "")));
        for (AgentCapabilityProfile p : tenantProfiles) {
            if (p.getId() == null) {
                continue;
            }
            Map<String, Object> row = gapRow(tenant, p.getId(), p.getName(), grants.grantsOfProfile(p.getId()),
                    byPublicName, labelByKey);
            if (row != null) {
                profileRows.add(row);
            }
        }
        notReviewed.put("profiles", profileRows);

        int ungrantedTools = 0;
        int ungrantedSkills = 0;
        int ungrantedPrompts = 0;
        int ungrantedResources = 0;
        for (CapabilityDescriptor d : own) {
            CapabilityType type = LabelCoverageReport.typeOf(d);
            if (granted.contains(d.getPublicName()) || coverage.why(tenant, type, d.getPublicName()) == null) {
                continue;
            }
            switch (type) {
                case TOOL -> ungrantedTools++;
                case SKILL -> ungrantedSkills++;
                case PROMPT -> ungrantedPrompts++;
                default -> ungrantedResources++;
            }
        }
        notReviewed.put("ungrantedTools", ungrantedTools);
        notReviewed.put("ungrantedSkills", ungrantedSkills);
        notReviewed.put("ungrantedPrompts", ungrantedPrompts);
        notReviewed.put("ungrantedResources", ungrantedResources);
        out.put("notReviewed", notReviewed);
        return out;
    }

    /**
     * One label's history, oldest first: each entry's time, what happened, the state before and after, the version,
     * who did it (an admin, a reference pack or the automatic development setup) and why. Empty when the tenant has no
     * such label.
     */
    public Optional<Map<String, Object>> history(String tenant, UUID id) {
        Optional<StoredLabel> label = store.find(tenant, id);
        if (label.isEmpty()) {
            return Optional.empty();
        }
        List<Map<String, Object>> entries = new ArrayList<>();
        for (IntentReviewEventEntity e : store.history(tenant, id)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("at", e.getAt() == null ? null : e.getAt().toInstant(ZoneOffset.UTC).toString());
            m.put("what", e.getEventType());
            m.put("from", e.getFromStatus());
            m.put("to", e.getToStatus());
            m.put("version", e.getLabelVersion());
            m.put("by", e.getActor());
            m.put("byPerson", LabelStore.ADMIN.equals(e.getActorKind()));
            m.put("reason", e.getReason());
            entries.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", id.toString());
        out.put("publicName", label.get().publicName());
        out.put("type", label.get().label().type().name());
        out.put("status", label.get().status().name());
        out.put("version", label.get().version());
        out.put("history", entries);
        return Optional.of(out);
    }

    private static Map<String, Object> counts(List<StoredLabel> all) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (LabelStatus s : LabelStatus.values()) {
            m.put(s.name().toLowerCase(Locale.ROOT), 0);
        }
        for (StoredLabel l : all) {
            m.merge(l.status().name().toLowerCase(Locale.ROOT), 1, (a, b) -> (Integer) a + (Integer) b);
        }
        return m;
    }

    private static Map<String, Object> labelRow(StoredLabel s, CapabilityDescriptor d,
                                                Map<UUID, DeclaredBaseline.Changed> changed,
                                                Map<String, Set<String>> usedBy, String whereNow,
                                                Map<UUID, StoredLabel> byId) {
        ToolLabel l = s.label();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.id().toString());
        m.put("type", l.type().name());
        m.put("protocol", s.protocol());
        m.put("server", s.owner());
        m.put("name", s.key());
        m.put("publicName", s.publicName());
        m.put("effect", effect(l));
        m.put("targetArg", l.targetArg());
        m.put("targetIsList", l.targetIsList());
        m.put("sideArg", l.sideArg());
        m.put("quantityArg", l.quantityArg());
        m.put("recipientArg", l.recipientArg());
        m.put("outsideContent", l.outsideContent());
        m.put("riskTier", s.riskTier() == null ? null : s.riskTier().name().toLowerCase(Locale.ROOT));
        m.put("note", l.note());
        // Build order step 83: what each of the tool's other inputs is for, by input name, and the one value a fixed
        // input may take; a call that gives a value to an input not listed here asks the person first.
        m.put("inputs", roleNames(l.inputs()));
        m.put("pinned", l.pinned());
        // Build order step 84: the values each scope input may take with no question ({"any": true} for any value).
        m.put("scopes", l.scopes());
        m.put("status", s.status().name());
        // While Stale, how the tool differs from the version the label was approved for (build order step 41): WORDING
        // keeps the label deciding (agents get the approved wording), and so does INPUT_ADDED (build order step 83: it
        // only gained inputs a call may leave out); CHANGED or UNCLEAR stops it until approved again.
        m.put("change", s.status() == LabelStatus.STALE ? changeWord(s.changeKind()) : null);
        m.put("changedParts", s.status() == LabelStatus.STALE ? DefinitionChange.wordsOf(s.changedParts()) : List.of());
        m.put("version", s.version());
        m.put("source", sourceWords(s.source(), byId));
        m.put("approvedBy", s.approvedBy());
        m.put("approvedAt", s.approvedAt() == null ? null : s.approvedAt().toString());
        m.put("reason", s.reason());
        // Where it was reviewed (build order step 35): the address's origin only, and whether its server or agent is
        // there now. A label left at another address decides nothing until the server comes back.
        m.put("origin", s.endpointOrigin());
        m.put("atCurrentAddress", whereNow == null ? null : s.boundTo(whereNow));
        boolean registered = d != null;
        m.put("registered", registered);
        m.put("fits", registered ? ToolLabelCatalog.matchesSchema(l, d.getInputSchema()) : null);
        // The tool, at the label's address, declares another version than the one the label was approved for: the
        // label may no longer describe it (build order step 35). Shown only; nothing is decided from it.
        DeclaredBaseline.Changed c = changed.get(s.id());
        m.put("changed", c == null ? null : changedRow(c));
        // An address template is granted as a resource (build order step 85).
        String granted = l.type() == CapabilityType.RESOURCE_TEMPLATE ? "RESOURCE" : l.type().name();
        m.put("usedBy", List.copyOf(usedBy.getOrDefault(granted + "\u0000" + s.publicName(), Set.of())));
        return m;
    }

    private static Map<String, Object> changedRow(DeclaredBaseline.Changed c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("item", c.item());
        m.put("approvedAt", c.approvedAt() == null ? null : c.approvedAt().toString());
        m.put("lastChangedAt", c.lastChangedAt() == null ? null
                : c.lastChangedAt().toInstant(ZoneOffset.UTC).toString());
        m.put("changes", c.changes());
        return m;
    }

    /**
     * Where a label came from, in words that follow "From the": a reference pack by its name, or, for a draft pre-filled
     * for a renamed server or agent, the label it had under the earlier name (build order step 35). Never an id.
     */
    static String sourceWords(String source, Map<UUID, StoredLabel> byId) {
        if (source != null && source.startsWith(COPY)) {
            StoredLabel from = null;
            try {
                from = byId.get(UUID.fromString(source.substring(COPY.length())));
            } catch (IllegalArgumentException e) {
                // not an id: the words below
            }
            return from == null ? "label it had under an earlier name"
                    : "label it had under the name '" + from.owner() + "'";
        }
        return LabelPack.displayName(source);
    }

    /** How a pre-filled copy's source starts: "copy:" and the id of the label it was copied from. */
    static final String COPY = "copy:";

    private Map<String, Object> registeredRow(String tenant, CapabilityDescriptor d,
                                              Map<String, StoredLabel> labelByKey) {
        CapabilityType type = LabelCoverageReport.typeOf(d);
        String why = coverage.why(tenant, type, d.getPublicName());
        StoredLabel label = labelByKey.get(key(type, d.getServerConfigName(), ToolLabelCatalog.registeredKey(type, d)));
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("server", d.getServerConfigName());
        m.put("type", type.name());
        m.put("name", d.getOriginalName());
        m.put("publicName", d.getPublicName());
        m.put("review", review(why));
        m.put("effect", why == null && label != null ? effect(label.label()) : null);
        m.put("labelId", label == null ? null : label.id().toString());
        m.put("labelStatus", label == null ? null : label.status().name());
        m.put("labelVersion", label == null ? null : label.version());
        // How it changed since the label was approved (build order step 41): only its wording (still decides), or
        // beyond wording (blocked or asks until approved again).
        boolean stale = label != null && label.status() == LabelStatus.STALE;
        m.put("change", stale ? changeWord(label.changeKind()) : null);
        m.put("changedParts", stale ? DefinitionChange.wordsOf(label.changedParts()) : List.of());
        return m;
    }

    /**
     * How a Stale label's tool changed, as the screens show it: WORDING (only its wording), INPUT_ADDED (only optional
     * inputs added, build order step 83; it still decides, and a call that uses a new input asks), CHANGED (beyond
     * that, or it can't be told, or not compared yet: all three decide nothing until approved again).
     */
    /** A label's other inputs with their roles as words, in input-name order (build order step 83). */
    static Map<String, String> roleNames(Map<String, LabelRole> inputs) {
        Map<String, String> out = new LinkedHashMap<>();
        inputs.forEach((input, role) -> out.put(input, role.name()));
        return out;
    }

    static String changeWord(String changeKind) {
        return StoredLabel.WORDING.equals(changeKind) ? "WORDING"
                : StoredLabel.INPUT_ADDED.equals(changeKind) ? "INPUT_ADDED" : "CHANGED";
    }

    /**
     * One agent's or profile's granted tools, skills, prompts and resources nobody reviewed, or null when there are
     * none.
     */
    private Map<String, Object> gapRow(String tenant, UUID id, String name, Map<String, Set<String>> granted,
                                       Map<String, CapabilityDescriptor> byPublicName,
                                       Map<String, StoredLabel> labelByKey) {
        if (granted == null) {
            return null;
        }
        List<Map<String, Object>> tools = gaps(tenant, granted.get("TOOL"), CapabilityType.TOOL, byPublicName,
                labelByKey);
        List<Map<String, Object>> skills = gaps(tenant, granted.get("SKILL"), CapabilityType.SKILL, byPublicName,
                labelByKey);
        // Build order step 85: prompts and resources nobody reviewed are refused, so they are gaps too.
        List<Map<String, Object>> prompts = gaps(tenant, granted.get("PROMPT"), CapabilityType.PROMPT, byPublicName,
                labelByKey);
        List<Map<String, Object>> resources = gaps(tenant, granted.get("RESOURCE"), CapabilityType.RESOURCE,
                byPublicName, labelByKey);
        if (tools.isEmpty() && skills.isEmpty() && prompts.isEmpty() && resources.isEmpty()) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id.toString());
        m.put("name", name);
        m.put("tools", tools);
        m.put("skills", skills);
        m.put("prompts", prompts);
        m.put("resources", resources);
        return m;
    }

    private List<Map<String, Object>> gaps(String tenant, Set<String> names, CapabilityType type,
                                           Map<String, CapabilityDescriptor> byPublicName,
                                           Map<String, StoredLabel> labelByKey) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (names == null) {
            return out;
        }
        for (String publicName : new TreeSet<>(names)) {
            String why = coverage.why(tenant, type, publicName);
            if (why == null) {
                continue;
            }
            Optional<CapabilityDescriptor> d = Optional.ofNullable(byPublicName.get(publicName));
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("publicName", publicName);
            m.put("server", d.map(CapabilityDescriptor::getServerConfigName).orElse(null));
            m.put("name", d.map(CapabilityDescriptor::getOriginalName).orElse(null));
            m.put("review", review(why));
            // A tool changed beyond its wording since its label was approved says so (build order step 41). A resource
            // is labelled by its address or its template (build order step 85).
            CapabilityType labelled = d.map(LabelCoverageReport::typeOf).orElse(type);
            m.put("type", labelled.name());
            StoredLabel label = d.isEmpty() ? null : labelByKey.get(key(labelled, d.get().getServerConfigName(),
                    ToolLabelCatalog.registeredKey(labelled, d.get())));
            boolean stale = label != null && label.status() == LabelStatus.STALE;
            m.put("change", stale ? changeWord(label.changeKind()) : null);
            m.put("changedParts", stale ? DefinitionChange.wordsOf(label.changedParts()) : List.of());
            out.add(m);
        }
        return out;
    }

    private static String key(CapabilityType type, String owner, String name) {
        return (type == null ? "" : type.name()) + "\u0000" + owner + "\u0000" + name;
    }

    private static List<GatewayAgentEntity> sortedAgents(List<GatewayAgentEntity> list) {
        List<GatewayAgentEntity> sorted = new ArrayList<>(list);
        sorted.sort(Comparator.comparing(a -> Objects.toString(a.getAgentName(), "")));
        return sorted;
    }

    private static String review(String why) {
        if (why == null) {
            return REVIEWED;
        }
        return LabelCoverageReport.MISMATCH.equals(why) ? MISFIT : NONE;
    }

    private static String effect(ToolLabel l) {
        return l.effect() == null ? null : l.effect().name().toLowerCase(Locale.ROOT);
    }
}
