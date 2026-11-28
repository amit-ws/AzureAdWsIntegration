package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * How the task was captured, kept with the task so every decision can say where its task came from.
 *
 * @param method           the local model, or the safe fallback
 * @param fallbackCause    why the fallback applied (for example {@code model-down}, {@code timeout}, {@code unsure});
 *                         required for a fallback, null otherwise
 * @param modelId          which model wrote the task; required when the model wrote it
 * @param modelFileS256    fingerprint of the exact model file, when known
 * @param promptVersion    version of the capture instructions given to the model
 * @param validatorVersion version of the code that checked the model's output
 */
public record CaptureInfo(
        CaptureMethod method,
        String fallbackCause,
        String modelId,
        String modelFileS256,
        String promptVersion,
        String validatorVersion) {
}
