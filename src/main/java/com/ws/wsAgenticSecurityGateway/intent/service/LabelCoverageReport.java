package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityProfileChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityRegistryChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ToolListingChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Which tools and skills granted to an agent nobody has reviewed as they are now (M1): at startup, and again whenever
 * grants, the registered tools or the labels change. A tool or skill with no label, with a label that no longer fits
 * the tool, or that changed beyond wording since its label was approved (build order step 41) counts as unreviewed;
 * while task checks are on, such a tool is refused unless the person asked for something to be sent (and even then it
 * waits for the person, and is refused when it would pass on an address or an amount), and such a skill
 * is refused. The report says so before anyone meets it.
 *
 * <p>Advisory only: it changes no decision, and runs whatever the intent setting is. A re-run is logged only when its
 * result changed, so a server that reconnects doesn't repeat it. Never throws.
 */
@Slf4j
@Component
public class LabelCoverageReport {

    static final String NO_REVIEW = "no review";
    static final String MISMATCH = "its review doesn't match the tool";
    static final String CHANGED = "it changed since it was reviewed";

    private final AgentCapabilityFilterService grants;
    private final CapabilityRegistryService registry;
    private final ToolLabelCatalog labels;
    private final GatewayAgentRepository agents;
    private final GatewayServerConfigRepository servers;

    private volatile boolean started;
    private Result last;

    public LabelCoverageReport(AgentCapabilityFilterService grants, CapabilityRegistryService registry,
                               ToolLabelCatalog labels, GatewayAgentRepository agents,
                               GatewayServerConfigRepository servers) {
        this.grants = grants;
        this.registry = registry;
        this.labels = labels;
        this.agents = agents;
        this.servers = servers;
    }

    /** One agent's unreviewed tools and skills, each "{name} ({why})". */
    record AgentGap(String agent, String tenant, List<String> tools, List<String> skills) {
    }

    /**
     * What one run found.
     *
     * @param gaps           agents granted something unreviewed, by agent name
     * @param reviewedTools  distinct reviewed tools granted to some agent
     * @param reviewedSkills distinct reviewed skills granted to some agent
     * @param loneTools      registered tools with no review that no agent is granted
     * @param loneSkills     registered skills with no review that no agent is granted
     */
    record Result(List<AgentGap> gaps, int reviewedTools, int reviewedSkills, int loneTools, int loneSkills) {
    }

    // After the capability filter's warm-up and refresh (@Order(100)), so it reads current grants.
    @EventListener(ApplicationReadyEvent.class)
    @Order(200)
    public void onReady() {
        started = true;
        run();
    }

    @EventListener(CapabilityRegistryChangedEvent.class)
    @Order(200)
    public void onRegistryChanged(CapabilityRegistryChangedEvent event) {
        if (started) {
            run(); // registry events before startup is over are covered by the startup report
        }
    }

    @EventListener(CapabilityProfileChangedEvent.class)
    @Order(200)
    public void onProfileChanged(CapabilityProfileChangedEvent event) {
        if (started) {
            run();
        }
    }

    /**
     * A label was approved, changed or flagged (build order steps 37 and 41), so what counts as reviewed may differ:
     * the doors are told the same way. Several changes within a second come as one.
     */
    @EventListener(ToolListingChangedEvent.class)
    @Order(200)
    public void onListingChanged(ToolListingChangedEvent event) {
        if (started) {
            run();
        }
    }

    /** Works the report out and logs it when it differs from the last one. Never throws. */
    synchronized void run() {
        try {
            Result r = compute();
            if (r.equals(last)) {
                return;
            }
            last = r;
            log(r);
        } catch (RuntimeException e) {
            log.warn("Couldn't check which granted tools and skills have been reviewed ({}); task checks are "
                    + "unaffected", e.getClass().getSimpleName());
        }
    }

    Result compute() {
        Map<UUID, Map<String, Set<String>>> byAgent = grants.grantsByAgent();
        Set<String> reviewedTools = new TreeSet<>();
        Set<String> reviewedSkills = new TreeSet<>();
        Set<String> granted = new TreeSet<>();
        Map<String, AgentGap> gaps = new TreeMap<>();
        for (Map.Entry<UUID, Map<String, Set<String>>> e : byAgent.entrySet()) {
            Map<String, Set<String>> byType = e.getValue() == null ? Map.of() : e.getValue();
            Optional<GatewayAgentEntity> agent = agents.findById(e.getKey());
            String tenant = agent.map(GatewayAgentEntity::getWsTenantName).orElse(null);
            List<String> tools = gaps(tenant, byType.get("TOOL"), CapabilityType.TOOL, reviewedTools, granted);
            List<String> skills = gaps(tenant, byType.get("SKILL"), CapabilityType.SKILL, reviewedSkills, granted);
            if (!tools.isEmpty() || !skills.isEmpty()) {
                String name = agent.map(GatewayAgentEntity::getAgentName).orElse(e.getKey().toString());
                String shown = tenant == null ? "unknown" : tenant;
                gaps.put(name + "\u0000" + shown + "\u0000" + e.getKey(), new AgentGap(name, shown, tools, skills));
            }
        }
        // Registered tools and skills no agent is granted, each judged by the labels of every tenant it belongs to.
        Map<String, Set<String>> tenantsOf = ownerTenants();
        int loneTools = 0;
        int loneSkills = 0;
        for (CapabilityDescriptor d : registry.getAllCapabilities()) {
            CapabilityType type = typeOf(d);
            if (type == null) {
                continue;
            }
            for (String tenant : tenantsOf.getOrDefault(owner(type, d.getServerConfigName()), Set.of())) {
                if (granted.contains(tenant + "\u0000" + d.getPublicName()) || why(tenant, type, d.getPublicName()) == null) {
                    continue;
                }
                if (type == CapabilityType.TOOL) {
                    loneTools++;
                } else {
                    loneSkills++;
                }
            }
        }
        return new Result(List.copyOf(gaps.values()), reviewedTools.size(), reviewedSkills.size(), loneTools,
                loneSkills);
    }

    /** Which tenants each server (tools) and agent (skills) belongs to, by kind and name. */
    private Map<String, Set<String>> ownerTenants() {
        Map<String, Set<String>> out = new HashMap<>();
        for (GatewayServerConfigEntity s : servers.findAll()) {
            if (s.getServerName() != null && s.getWsTenantName() != null) {
                out.computeIfAbsent(owner(CapabilityType.TOOL, s.getServerName()), k -> new TreeSet<>())
                        .add(s.getWsTenantName());
            }
        }
        for (GatewayAgentEntity a : agents.findAll()) {
            if (a.getAgentName() != null && a.getWsTenantName() != null) {
                out.computeIfAbsent(owner(CapabilityType.SKILL, a.getAgentName()), k -> new TreeSet<>())
                        .add(a.getWsTenantName());
            }
        }
        return out;
    }

    private static String owner(CapabilityType type, String name) {
        return type.name() + "\u0000" + name;
    }

    /** The unreviewed among one agent's grants of one type, as "{name} ({why})", sorted; the reviewed are counted. */
    private List<String> gaps(String tenant, Collection<String> names, CapabilityType type, Set<String> reviewed,
                              Set<String> granted) {
        List<String> out = new ArrayList<>();
        if (names == null) {
            return out;
        }
        for (String name : new TreeSet<>(names)) {
            granted.add(tenant + "\u0000" + name);
            String why = why(tenant, type, name);
            if (why == null) {
                reviewed.add(tenant + "\u0000" + name);
            } else {
                out.add(name + " (" + why + ")");
            }
        }
        return out;
    }

    /**
     * Why a tool or skill counts as unreviewed for a tenant ({@link #NO_REVIEW}, {@link #CHANGED} or {@link #MISMATCH}),
     * or null when
     * the tenant has an approved label that fits it. Found by the server or agent and name the gateway registered it
     * under, so a name two servers could share never picks the wrong label. The admin's view of the labels
     * ({@code LabelReviewView}) uses the same judgement.
     */
    String why(String tenant, CapabilityType type, String publicName) {
        Optional<CapabilityDescriptor> d = registry.lookupByPublicName(publicName);
        boolean keyed = d.isPresent() && d.get().getServerConfigName() != null && d.get().getOriginalName() != null;
        Optional<StoredLabel> label = keyed
                ? labels.findByKey(tenant, type, d.get().getServerConfigName(), d.get().getOriginalName())
                : labels.find(tenant, type, publicName);
        if (label.isEmpty()) {
            return keyed && labels.changedByKey(tenant, type, d.get().getServerConfigName(),
                    d.get().getOriginalName()).isPresent() ? CHANGED : NO_REVIEW;
        }
        if (d.isPresent() && !ToolLabelCatalog.matchesSchema(label.get().label(), d.get().getInputSchema())) {
            return MISMATCH;
        }
        return null;
    }

    /** TOOL or SKILL for a registered tool or skill; null for prompts and resources, which are never unreviewed. */
    static CapabilityType typeOf(CapabilityDescriptor d) {
        if (d == null || d.getType() == null) {
            return null;
        }
        return switch (d.getType()) {
            case TOOL -> CapabilityType.TOOL;
            case SKILL -> CapabilityType.SKILL;
            default -> null; // prompts and resources are never unreviewed: they count as reads
        };
    }

    private static void log(Result r) {
        for (AgentGap g : r.gaps()) {
            List<String> items = new ArrayList<>(g.tools());
            items.addAll(g.skills());
            StringBuilder text = new StringBuilder();
            if (!g.tools().isEmpty()) {
                text.append(" While task checks are on, these tools are refused unless the person asked for something "
                        + "to be sent; even then each step waits for the person's approval, and one that would pass on "
                        + "an address, a destination, an account number or an amount of money is refused.");
            }
            if (!g.skills().isEmpty()) {
                text.append(g.tools().isEmpty() ? " While task checks are on, these skills are refused."
                        : " These skills are refused.");
            }
            log.warn("Agent '{}' (tenant '{}') can use tools or skills not reviewed as they are now: {}.{} To clear "
                    + "this, have an admin approve them on the dashboard's setup page, or take them out of the agent's "
                    + "capability profile.", g.agent(), g.tenant(), String.join(", ", items), text);
        }
        if (r.gaps().isEmpty()) {
            log.info("Every tool and skill granted to an agent has been reviewed ({}, {}).",
                    count(r.reviewedTools(), "tool"), count(r.reviewedSkills(), "skill"));
        }
        int lone = r.loneTools() + r.loneSkills();
        if (lone > 0) {
            List<String> parts = new ArrayList<>(2);
            if (r.loneTools() > 0) {
                parts.add(count(r.loneTools(), "registered tool"));
            }
            if (r.loneSkills() > 0) {
                parts.add(count(r.loneSkills(), "skill"));
            }
            log.info("{} {} no review. No agent's profile grants {}, but a caller the gateway can't link to an agent "
                    + "isn't held to any profile; while task checks are on, such steps meet the same checks.",
                    String.join(" and ", parts), lone == 1 ? "has" : "have", lone == 1 ? "it" : "them");
        }
    }

    /** "1 tool", "2 tools". */
    private static String count(int n, String what) {
        return n + " " + what + (n == 1 ? "" : "s");
    }
}
