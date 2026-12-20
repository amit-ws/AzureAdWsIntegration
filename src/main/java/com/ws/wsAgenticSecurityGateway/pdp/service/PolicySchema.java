package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.sts.model.Principal;

import java.time.DayOfWeek;
import java.time.Month;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The kind of every value the engine sets itself on a step (engine plan M6), read by the save check: the context
 * values, the agent's details and the resource's details. A test holds each table to the engine's own name sets and to
 * the values {@link CedarPolicyEngine} really puts on a step, so the two can't drift apart.
 *
 * <p>Values a tenant adds (custom attributes) and values worked out from the person's request come with their own kinds,
 * through {@link PolicyReadCheck.Names}.
 */
public final class PolicySchema {

    /** What a delegation chain's root and actor can be, written as the chain writes them. */
    static final List<String> CHAIN_TYPES = Arrays.stream(Principal.PrincipalType.values())
            .map(t -> t.name().toLowerCase(Locale.ROOT)).toList();

    /** context.&lt;name&gt;: the values the engine sets itself. */
    static final Map<String, PolicyValueType> CONTEXT = context();

    /** principal.&lt;name&gt;: the agent's details. */
    static final Map<String, PolicyValueType> AGENT = agent();

    /** resource.&lt;name&gt;: the resource's details. */
    static final Map<String, PolicyValueType> RESOURCE = resource();

    private PolicySchema() {
    }

    /** The kind of a built-in value, or null when the engine sets no such value. */
    static PolicyValueType builtIn(String source, String name) {
        return switch (source) {
            case "context" -> CONTEXT.get(name);
            case "principal" -> AGENT.get(name);
            case "resource" -> RESOURCE.get(name);
            default -> null;
        };
    }

    private static Map<String, PolicyValueType> context() {
        Map<String, PolicyValueType> m = new LinkedHashMap<>();
        m.put("businessHours", PolicyValueType.YES_NO);
        m.put("hour", PolicyValueType.number(0L, 23L));
        m.put("minute", PolicyValueType.number(0L, 59L));
        m.put("dayOfWeek", PolicyValueType.words(Arrays.stream(DayOfWeek.values()).map(Enum::name).toList()));
        m.put("month", PolicyValueType.words(Arrays.stream(Month.values()).map(Enum::name).toList()));
        m.put("year", PolicyValueType.NUMBER);
        m.put("sourceIp", PolicyValueType.TEXT);
        m.put("serverName", PolicyValueType.TEXT);
        m.put("resourceName", PolicyValueType.TEXT);
        m.put("correlationId", PolicyValueType.TEXT);
        m.put("argumentsFlat", PolicyValueType.TEXT);
        m.put("actChainDepth", PolicyValueType.number(1L, null));
        m.put("rootType", PolicyValueType.words(CHAIN_TYPES));
        m.put("rootId", PolicyValueType.TEXT);
        m.put("rootVerified", PolicyValueType.YES_NO);
        m.put("actorType", PolicyValueType.words(CHAIN_TYPES));
        m.put("actorId", PolicyValueType.TEXT);
        m.put("actorVerified", PolicyValueType.YES_NO);
        return Map.copyOf(m);
    }

    private static Map<String, PolicyValueType> agent() {
        Map<String, PolicyValueType> m = new LinkedHashMap<>();
        m.put("name", PolicyValueType.TEXT);
        m.put("version", PolicyValueType.TEXT);
        m.put("approvalStatus", PolicyValueType.TEXT);
        m.put("sessionId", PolicyValueType.TEXT);
        for (String list : CedarPolicyEngine.LIST_DETAILS) {
            m.put(list, PolicyValueType.LIST);
        }
        return Map.copyOf(m);
    }

    private static Map<String, PolicyValueType> resource() {
        Map<String, PolicyValueType> m = new LinkedHashMap<>();
        for (String name : CedarPolicyEngine.RESOURCE_DETAILS) {
            m.put(name, PolicyValueType.TEXT);
        }
        return Map.copyOf(m);
    }
}
