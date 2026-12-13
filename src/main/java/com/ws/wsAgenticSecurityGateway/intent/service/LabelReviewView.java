package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.AgentCapabilityProfile;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.AgentCapabilityProfileRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.DeclaredBaseline;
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
 * What a gateway admin sees of the tool labels (engine plan, build order step 7): the labels in use, and which tools
 * and skills of the admin's own tenant nobody reviewed, by agent, by capability profile and by server, before any
 * step meets them. Read-only and worked out on each read, with the same judgement the checks use
 * ({@link LabelCoverageReport#why}): a tool or skill with no label, or with one that no longer fits the tool, is
 * unreviewed.
 *
 * <p>Only the tenant's own servers, agents and profiles are read. Labels themselves are the same for every tenant
 * (one file ships with the gateway), but whether each one is in use is read from the tenant's own tools.
 */
@Component
public class LabelReviewView {

    /** Where today's labels come from: the file that ships with the gateway (config packs replace it in M7). */
    static final String SOURCE = "bundled";
    /** A registered tool or skill with a label that fits it. */
    static final String REVIEWED = "reviewed";
    /** No label at all. */
    static final String NONE = "none";
    /** A label that no longer fits the tool as it is registered now. */
    static final String MISFIT = "mismatch";

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final TypeReference<Map<String, Object>> AS_MAP = new TypeReference<>() {
    };

    private final ToolLabelCatalog labels;
    private final LabelCoverageReport coverage;
    private final CapabilityRegistryService registry;
    private final AgentCapabilityFilterService grants;
    private final GatewayAgentRepository agents;
    private final AgentCapabilityProfileRepository profiles;
    private final GatewayServerConfigRepository servers;
    private final DeclaredBaseline baseline;

    public LabelReviewView(ToolLabelCatalog labels, LabelCoverageReport coverage, CapabilityRegistryService registry,
                           AgentCapabilityFilterService grants, GatewayAgentRepository agents,
                           AgentCapabilityProfileRepository profiles, GatewayServerConfigRepository servers,
                           DeclaredBaseline baseline) {
        this.labels = labels;
        this.coverage = coverage;
        this.registry = registry;
        this.grants = grants;
        this.agents = agents;
        this.profiles = profiles;
        this.servers = servers;
        this.baseline = baseline;
    }

    /**
     * The labels and the unreviewed tools and skills of one tenant.
     * <ul>
     *   <li>{@code source}: where the labels come from ({@value #SOURCE});</li>
     *   <li>{@code labels}: every label in file order, as written in the file (its effect in lower case), with
     *       {@code registered} (a tool or skill of this tenant has its name now) and {@code fits} (it fits that
     *       tool; null when none is registered);</li>
     *   <li>{@code registered}: every tool and skill of this tenant registered now, by server (an agent's name for a
     *       skill), each {@value #REVIEWED}, {@value #NONE} or {@value #MISFIT}, with its label's effect when
     *       reviewed;</li>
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

        // The tenant's registered tools and skills: tools of its own servers, skills of its own agents.
        List<CapabilityDescriptor> own = new ArrayList<>();
        Map<String, CapabilityDescriptor> byPublicName = new HashMap<>();
        for (CapabilityDescriptor d : registry.getAllCapabilities()) {
            CapabilityType type = LabelCoverageReport.typeOf(d);
            if (type == null || d.getPublicName() == null) {
                continue;
            }
            Set<String> owners = type == CapabilityType.SKILL ? agentNames : serverNames;
            if (owners.contains(d.getServerConfigName())) {
                own.add(d);
                byPublicName.put(d.getPublicName(), d);
            }
        }
        own.sort(Comparator.comparing((CapabilityDescriptor d) -> Objects.toString(d.getServerConfigName(), ""))
                .thenComparing(d -> Objects.toString(d.getOriginalName(), ""))
                .thenComparing(CapabilityDescriptor::getPublicName));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("source", SOURCE);
        List<String> names = new ArrayList<>();
        for (ToolLabel l : labels.all()) {
            names.add(l.name());
        }
        out.put("labels", labelRows(byPublicName, baseline.byName(tenant, names)));
        List<Map<String, Object>> registered = new ArrayList<>();
        for (CapabilityDescriptor d : own) {
            registered.add(registeredRow(d));
        }
        out.put("registered", registered);

        Map<String, Object> notReviewed = new LinkedHashMap<>();
        Set<String> granted = new HashSet<>();
        Map<UUID, Map<String, Set<String>>> byAgent = grants.grantsByAgent();
        List<Map<String, Object>> agentRows = new ArrayList<>();
        for (GatewayAgentEntity a : sortedAgents(tenantAgents)) {
            Map<String, Set<String>> g = a.getId() == null ? null : byAgent.get(a.getId());
            if (g == null) {
                continue;
            }
            granted.addAll(g.getOrDefault("TOOL", Set.of()));
            granted.addAll(g.getOrDefault("SKILL", Set.of()));
            Map<String, Object> row = gapRow(a.getId(), a.getAgentName(), g, byPublicName);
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
            Map<String, Object> row = gapRow(p.getId(), p.getName(), grants.grantsOfProfile(p.getId()),
                    byPublicName);
            if (row != null) {
                profileRows.add(row);
            }
        }
        notReviewed.put("profiles", profileRows);

        int ungrantedTools = 0;
        int ungrantedSkills = 0;
        for (CapabilityDescriptor d : own) {
            CapabilityType type = LabelCoverageReport.typeOf(d);
            if (granted.contains(d.getPublicName()) || coverage.why(type, d.getPublicName()) == null) {
                continue;
            }
            if (type == CapabilityType.TOOL) {
                ungrantedTools++;
            } else {
                ungrantedSkills++;
            }
        }
        notReviewed.put("ungrantedTools", ungrantedTools);
        notReviewed.put("ungrantedSkills", ungrantedSkills);
        out.put("notReviewed", notReviewed);
        return out;
    }

    private List<Map<String, Object>> labelRows(Map<String, CapabilityDescriptor> byPublicName,
                                                Map<String, DeclaredBaseline.Changed> changed) {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (ToolLabel l : labels.all()) {
            // The label as written in the file, field for field (its role inputs keep the file's own names).
            Map<String, Object> m = new LinkedHashMap<>(JSON.convertValue(l, AS_MAP));
            m.put("effect", effect(l));
            CapabilityDescriptor d = byPublicName.get(l.name());
            boolean registered = d != null && LabelCoverageReport.typeOf(d) == l.type();
            m.put("registered", registered);
            m.put("fits", registered ? ToolLabelCatalog.matchesSchema(l, d.getInputSchema()) : null);
            // The tool declares something other than what the gateway first kept from it: the label may no longer
            // describe it (build order step 27). Shown only; nothing is decided from it.
            DeclaredBaseline.Changed c = registered ? changed.get(DeclaredBaseline.key(l.type().name(), l.name()))
                    : null;
            m.put("changed", c == null ? null : changedRow(c));
            rows.add(m);
        }
        return rows;
    }

    private static Map<String, Object> changedRow(DeclaredBaseline.Changed c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("item", c.item());
        m.put("firstSeenAt", c.firstSeenAt() == null ? null : c.firstSeenAt().toInstant(ZoneOffset.UTC).toString());
        m.put("lastChangedAt", c.lastChangedAt() == null ? null
                : c.lastChangedAt().toInstant(ZoneOffset.UTC).toString());
        m.put("changes", c.changes());
        return m;
    }

    private Map<String, Object> registeredRow(CapabilityDescriptor d) {
        CapabilityType type = LabelCoverageReport.typeOf(d);
        String why = coverage.why(type, d.getPublicName());
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("server", d.getServerConfigName());
        m.put("type", type.name());
        m.put("name", d.getOriginalName());
        m.put("publicName", d.getPublicName());
        m.put("review", review(why));
        m.put("effect", why == null ? labels.find(type, d.getPublicName()).map(LabelReviewView::effect).orElse(null)
                : null);
        return m;
    }

    /** One agent's or profile's granted tools and skills nobody reviewed, or null when there are none. */
    private Map<String, Object> gapRow(UUID id, String name, Map<String, Set<String>> granted,
                                       Map<String, CapabilityDescriptor> byPublicName) {
        if (granted == null) {
            return null;
        }
        List<Map<String, Object>> tools = gaps(granted.get("TOOL"), CapabilityType.TOOL, byPublicName);
        List<Map<String, Object>> skills = gaps(granted.get("SKILL"), CapabilityType.SKILL, byPublicName);
        if (tools.isEmpty() && skills.isEmpty()) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id.toString());
        m.put("name", name);
        m.put("tools", tools);
        m.put("skills", skills);
        return m;
    }

    private List<Map<String, Object>> gaps(Set<String> names, CapabilityType type,
                                           Map<String, CapabilityDescriptor> byPublicName) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (names == null) {
            return out;
        }
        for (String publicName : new TreeSet<>(names)) {
            String why = coverage.why(type, publicName);
            if (why == null) {
                continue;
            }
            Optional<CapabilityDescriptor> d = Optional.ofNullable(byPublicName.get(publicName));
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("publicName", publicName);
            m.put("server", d.map(CapabilityDescriptor::getServerConfigName).orElse(null));
            m.put("name", d.map(CapabilityDescriptor::getOriginalName).orElse(null));
            m.put("review", review(why));
            out.add(m);
        }
        return out;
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
