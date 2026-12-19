package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.AgentCapabilityProfileAssignmentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import org.springframework.stereotype.Component;

/**
 * What the gateway's own setup says about agents and servers, for drafting labels (build order step 39): an agent
 * given a gateway profile acts through the gateway, so its skills are handovers; a server two admins marked trusted
 * vouches for what it says about its tools. Read from the gateway's own tables, never from what an agent or server
 * declares.
 */
@Component
public class GatewayOwnerFacts implements SetupService.OwnerFacts {

    private final GatewayAgentRepository agents;
    private final AgentCapabilityProfileAssignmentRepository assignments;
    private final IntentTrustMarkRepository marks;

    public GatewayOwnerFacts(GatewayAgentRepository agents, AgentCapabilityProfileAssignmentRepository assignments,
                             IntentTrustMarkRepository marks) {
        this.agents = agents;
        this.assignments = assignments;
        this.marks = marks;
    }

    @Override
    public boolean handsOver(String tenant, String agent) {
        if (tenant == null || agent == null) {
            return false;
        }
        for (GatewayAgentEntity a : agents.findByAgentNameAndWsTenantName(agent, tenant)) {
            if (a.getId() != null && !assignments.findByAgentId(a.getId()).isEmpty()) {
                return true;
            }
        }
        return false;
    }

    @Override
    public boolean trusted(String tenant, String server, String endpointS256) {
        if (tenant == null || server == null || endpointS256 == null) {
            return false;
        }
        return marks.findByWsTenantNameAndStatus(tenant, IntentTrustMarkEntity.ACTIVE).stream()
                .anyMatch(m -> IntentTrustMarkEntity.TRUSTED_SERVER.equals(m.getKind())
                        && TrustMarks.MCP.equals(m.getProtocol()) && server.equals(m.getOwnerName())
                        && endpointS256.equals(m.getEndpointS256()));
    }
}
