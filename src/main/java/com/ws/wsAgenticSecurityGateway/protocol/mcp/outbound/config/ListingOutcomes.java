package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.McpErrors;
import io.modelcontextprotocol.spec.McpSchema;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * How one listing of a tool server ended, per kind, stamped with its place in the process's listings.
 *
 * <ul>
 *   <li>A kind the server doesn't advertise after a successful initialize is NOT_OFFERED: a completed empty listing.</li>
 *   <li>The listing is one try for tools, resources and prompts: the first call that throws ends it, so that kind is
 *       FAILED (or NOT_OFFERED when the server answered "not supported") and the advertised kinds after it NOT_RUN.</li>
 *   <li>Templates belong to resources: NOT_OFFERED with no call when resources aren't advertised, listed in their own
 *       try when the resources listing got an answer, NOT_RUN when it didn't.</li>
 *   <li>No capabilities at all: nothing completed.</li>
 * </ul>
 */
public final class ListingOutcomes {

    public static final String TOOL = "TOOL";
    public static final String PROMPT = "PROMPT";
    public static final String RESOURCE = "RESOURCE";
    public static final String RESOURCE_TEMPLATE = "RESOURCE_TEMPLATE";

    private final Map<String, ListingOutcome> outcomes;
    private final long sequence;
    private final Instant listedAt;

    private ListingOutcomes(Map<String, ListingOutcome> outcomes, long sequence, Instant listedAt) {
        this.outcomes = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(outcomes));
        this.sequence = sequence;
        this.listedAt = listedAt;
    }

    /** When the listing completed. */
    public Instant listedAt() {
        return listedAt;
    }

    /** The outcomes in the sync record's order: tools, prompts, resources, templates. */
    public Map<String, ListingOutcome> asMap() {
        return outcomes;
    }

    public ListingOutcome of(String kind) {
        return outcomes.get(kind);
    }

    public long sequence() {
        return sequence;
    }

    /** For example "TOOL=COMPLETED:133;PROMPT=NOT_OFFERED;RESOURCE=NOT_OFFERED;RESOURCE_TEMPLATE=NOT_OFFERED". */
    public String text() {
        StringBuilder out = new StringBuilder();
        outcomes.forEach((kind, outcome) -> out.append(out.length() == 0 ? "" : ";").append(kind).append('=')
                .append(outcome.text()));
        return out.toString();
    }

    @Override
    public String toString() {
        return text();
    }

    static Builder start(McpSchema.ServerCapabilities caps) {
        return new Builder(caps);
    }

    /** Filled in as the listing runs; every kind starts NOT_RUN (advertised) or NOT_OFFERED (not advertised). */
    static final class Builder {

        private final Map<String, ListingOutcome> outcomes = new LinkedHashMap<>();
        private final McpSchema.ServerCapabilities caps;

        private Builder(McpSchema.ServerCapabilities caps) {
            this.caps = caps;
            outcomes.put(TOOL, start(caps == null ? null : caps.tools()));
            outcomes.put(PROMPT, start(caps == null ? null : caps.prompts()));
            outcomes.put(RESOURCE, start(caps == null ? null : caps.resources()));
            outcomes.put(RESOURCE_TEMPLATE, start(caps == null ? null : caps.resources()));
        }

        private ListingOutcome start(Object advertised) {
            return caps == null || advertised != null ? ListingOutcome.NOT_RUN : ListingOutcome.NOT_OFFERED;
        }

        void completed(String kind, int count) {
            outcomes.put(kind, ListingOutcome.completed(count));
        }

        /** The one try ended at this kind's call: FAILED, or NOT_OFFERED when the server said it isn't supported. */
        void ended(String kind, Throwable e) {
            if (kind != null && outcomes.get(kind).status() == ListingOutcome.Status.NOT_RUN) {
                outcomes.put(kind, McpErrors.isCapabilityUnsupported(e) ? ListingOutcome.NOT_OFFERED : ListingOutcome.FAILED);
            }
        }

        /** Whether templates are listed: resources advertised, and the resources listing got an answer. */
        boolean listTemplates() {
            ListingOutcome resources = outcomes.get(RESOURCE);
            return caps != null && caps.resources() != null && resources.isComplete();
        }

        void templates(int count) {
            outcomes.put(RESOURCE_TEMPLATE, ListingOutcome.completed(count));
        }

        void templatesFailed(Throwable e) {
            outcomes.put(RESOURCE_TEMPLATE,
                    McpErrors.isCapabilityUnsupported(e) ? ListingOutcome.NOT_OFFERED : ListingOutcome.FAILED);
        }

        ListingOutcomes build(long sequence) {
            return new ListingOutcomes(outcomes, sequence, Instant.now());
        }
    }
}
