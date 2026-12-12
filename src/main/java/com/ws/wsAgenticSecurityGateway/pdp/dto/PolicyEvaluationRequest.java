package com.ws.wsAgenticSecurityGateway.pdp.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder(toBuilder = true)
public class PolicyEvaluationRequest {

    private String agentName;
    private String agentVersion;
    private String agentApprovalStatus;
    private String agentSessionId;

    private String agentClientId;
    private String jwtSubject;
    private List<String> agentRoles;
    private List<String> realmRoles;
    private List<String> clientRoles;
    private List<String> agentGroups;
    private String userIdentity;
    private String tokenType;
    private Map<String, Object> jwtCustomClaims;

    /** Delegation lineage (root human/NHI -> agent actor), in the act_chain claim form. */
    private List<Map<String, Object>> actChain;

    private String action;

    private String resourceName;
    private String serverName;
    private String originalName;
    private String resourceType;

    private Map<String, Object> arguments;
    private String correlationId;
    private String sourceIp;

    private Map<String, Object> customAttributes;

    /**
     * A copy whose lists and maps are copies too (each act_chain entry included), so adding facts to one request
     * later never changes the other. The values inside them are shared: nothing changes those in place.
     */
    public PolicyEvaluationRequest copy() {
        List<Map<String, Object>> chain = null;
        if (actChain != null) {
            chain = new ArrayList<>(actChain.size());
            for (Map<String, Object> link : actChain) {
                chain.add(copyOf(link));
            }
        }
        return toBuilder()
                .agentRoles(copyOf(agentRoles))
                .realmRoles(copyOf(realmRoles))
                .clientRoles(copyOf(clientRoles))
                .agentGroups(copyOf(agentGroups))
                .jwtCustomClaims(copyOf(jwtCustomClaims))
                .actChain(chain)
                .arguments(copyOf(arguments))
                .customAttributes(copyOf(customAttributes))
                .build();
    }

    private static <T> List<T> copyOf(List<T> list) {
        return list == null ? null : new ArrayList<>(list);
    }

    private static <K, V> Map<K, V> copyOf(Map<K, V> map) {
        return map == null ? null : new LinkedHashMap<>(map);
    }
}
