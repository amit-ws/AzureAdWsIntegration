package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.Map;
import java.util.UUID;

/**
 * The facts a step would have had if a label in preview decided it (build order step 42), worked out with the step's
 * own facts and reserving nothing. Never applied to the step: only checked afterwards and recorded.
 *
 * @param previewId the preview
 * @param facts     the step's facts with that label, or null when the label can't change the step's decision (the step
 *                  had no valid request) or the facts couldn't be worked out ({@code failed})
 * @param failed    true when working them out failed: recorded as a failed preview check, never as a decision
 */
public record PreviewFacts(UUID previewId, Map<String, Object> facts, boolean failed) {

    /** The step would have gone the same way whatever the label: it had no valid request. */
    public static PreviewFacts same(UUID previewId) {
        return new PreviewFacts(previewId, null, false);
    }

    public static PreviewFacts of(UUID previewId, Map<String, Object> facts) {
        return new PreviewFacts(previewId, facts == null ? null
                : java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(facts)), false);
    }

    public static PreviewFacts failed(UUID previewId) {
        return new PreviewFacts(previewId, null, true);
    }
}
