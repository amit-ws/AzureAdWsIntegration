package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import org.a2aproject.sdk.spec.AgentCapabilities;
import org.a2aproject.sdk.spec.AgentCard;
import org.a2aproject.sdk.spec.AgentInterface;
import org.a2aproject.sdk.spec.AgentSkill;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Set;

/**
 * Builds the gateway's own A2A {@link AgentCard} — the self-description served at
 * {@code /a2a/.well-known/agent-card.json} so other agents can discover the skills the gateway fronts. Skills
 * are projected from the registered {@code SKILL} capabilities, so the card always reflects exactly what the
 * gateway governs. (Ingesting a <em>downstream</em> agent's card into the registry is Band 5.)
 *
 * <p>Build order step 106: a signed-in caller reads its own card (A2A's authenticated extended card), with only the
 * skills its capability profile lets it use, so a console offers the person exactly what it may call.
 */
@Service
public class A2aAgentCardService {

    private final CapabilityRegistryService registryService;
    /** Build order step 106: who is asking, judged as the tool door's lists judge it. */
    private final AgentRegistryService agents;
    /** Build order step 106: the skills a caller's capability profile lets it use. */
    private final AgentCapabilityFilterService profiles;

    @Value("${ws.a2a.card.name:WhiteSwan Agentic Gateway}")
    private String cardName;

    @Value("${ws.a2a.card.description:Governed A2A gateway — every agent-to-agent skill invocation is authenticated, delegated (OBO), policy-checked, and audited.}")
    private String cardDescription;

    @Value("${ws.a2a.card.version:1.0.0}")
    private String cardVersion;

    @Value("${ws.a2a.card.url:http://localhost:9492/a2a}")
    private String cardUrl;

    public A2aAgentCardService(CapabilityRegistryService registryService, AgentRegistryService agents,
                               AgentCapabilityFilterService profiles) {
        this.registryService = registryService;
        this.agents = agents;
        this.profiles = profiles;
    }

    /** The gateway's Agent Card, with one A2A skill per registered {@code SKILL} capability. */
    public AgentCard buildCard() {
        return card(registryService.getByType(CapabilityDescriptor.CapabilityType.SKILL));
    }

    /**
     * Build order step 106: the card a signed-in caller reads, with only the skills its capability profile lets it use,
     * as the tool door's lists show an agent only its own tools. The caller is the agent its verified identity names in
     * the tenant, judged as those lists judge it: one an administrator deprovisioned or blocked is refused, in the
     * door's words; one that isn't known or approved yet is shown no skill, and the answer says why.
     */
    public CallerCard cardFor(String caller, String tenant) {
        if (caller == null || caller.isBlank()) {
            return CallerCard.shown(card(List.of()), "The sign-in names no agent");
        }
        AgentRegistryService.ListStanding standing = agents.listStanding(caller, tenant);
        if (standing.refusalCode() != null) {
            return new CallerCard(null, standing.refusalCode(), standing.refusal(), standing.recordReason(), null);
        }
        if (standing.agentId() == null) {
            return CallerCard.shown(card(List.of()), standing.nothingBecause());
        }
        Set<String> allowed = profiles.getAllowedCapabilities(standing.agentId(),
                CapabilityDescriptor.CapabilityType.SKILL.name());
        List<CapabilityDescriptor> skills = registryService.getByType(CapabilityDescriptor.CapabilityType.SKILL)
                .stream().filter(d -> allowed.contains(d.getPublicName())).toList();
        return CallerCard.shown(card(skills), skills.isEmpty() ? "Its capability profile allows no skill" : null);
    }

    /**
     * What a signed-in caller is shown (build order step 106): its card, and why it has no skill when it has none; or,
     * when it may not use the gateway at all, the door's refusal, its words and its record. Exactly one of card and
     * refusal is set.
     */
    public record CallerCard(AgentCard card, GatewayErrorCode refusalCode, String refusal, String recordReason,
                             String emptyBecause) {
        static CallerCard shown(AgentCard card, String emptyBecause) {
            return new CallerCard(card, null, null, null, emptyBecause);
        }
    }

    /** The gateway's card with these skills: all but its skills is the same for every caller. */
    private AgentCard card(List<CapabilityDescriptor> shown) {
        List<AgentSkill> skills = shown.stream().map(this::toSkill).toList();

        // Build order step 106: a signed-in caller can read its own card, with its own skills (see cardFor).
        AgentCapabilities capabilities = AgentCapabilities.builder()
                .streaming(false)
                .pushNotifications(false)
                .extendedAgentCard(true)
                .build();

        return AgentCard.builder()
                .name(cardName)
                .description(cardDescription)
                .version(cardVersion)
                .url(cardUrl)
                .preferredTransport("JSONRPC")
                .supportedInterfaces(List.of(new AgentInterface("JSONRPC", cardUrl)))
                .capabilities(capabilities)
                .defaultInputModes(List.of("text/plain"))
                .defaultOutputModes(List.of("text/plain"))
                .skills(skills)
                .build();
    }

    /**
     * The single registered skill's public name when exactly one exists — the fallback target for a message
     * that does not name a skill. {@code null} when zero or many are registered (then the message must name
     * the target in {@code metadata.skillId}).
     */
    public String singleSkillOrNull() {
        List<CapabilityDescriptor> skills = registryService.getByType(CapabilityDescriptor.CapabilityType.SKILL);
        return skills.size() == 1 ? skills.get(0).getPublicName() : null;
    }

    private AgentSkill toSkill(CapabilityDescriptor descriptor) {
        return AgentSkill.builder()
                .id(descriptor.getPublicName())
                .name(descriptor.getPublicName())
                .description(descriptor.getDescription() != null ? descriptor.getDescription() : "")
                .tags(List.of("gateway"))
                .build();
    }
}
