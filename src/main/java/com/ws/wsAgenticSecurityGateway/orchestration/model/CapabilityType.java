package com.ws.wsAgenticSecurityGateway.orchestration.model;

/**
 * The kind of capability a {@link Hop} targets. Protocol-agnostic: the spine
 * ({@code HopOrchestrator}) branches on this to select the PDP builder, the resolved
 * descriptor field, and the adapter dispatch method. Extensible per protocol — {@code SKILL} is the
 * A2A agent→agent unit, invoked like a {@code TOOL} but dispatched to a downstream agent.
 *
 * <p>{@code RESOURCE_TEMPLATE} (build order step 85) is a server's resource address template, as its label and its
 * kept declaration name it: a step never targets one, since an agent reads a concrete address, which is a
 * {@code RESOURCE} step routed to its template.
 */
public enum CapabilityType {
    TOOL,
    PROMPT,
    RESOURCE,
    SKILL,
    RESOURCE_TEMPLATE;

    /** The kinds a step can target: every kind but {@code RESOURCE_TEMPLATE}. */
    public static java.util.List<CapabilityType> stepKinds() {
        return java.util.List.of(TOOL, PROMPT, RESOURCE, SKILL);
    }
}
