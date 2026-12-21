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
 * @param typed            what of the person's message they typed (build order step 74): only that part was read; null
 *                         for a request read before marks were kept, and for a request no person's message made
 */
public record CaptureInfo(
        CaptureMethod method,
        String fallbackCause,
        String modelId,
        String modelFileS256,
        String promptVersion,
        String validatorVersion,
        TypedWords typed) {

    /** How a request was read, with nothing kept about what of the message was typed. */
    public CaptureInfo(CaptureMethod method, String fallbackCause, String modelId, String modelFileS256,
                       String promptVersion, String validatorVersion) {
        this(method, fallbackCause, modelId, modelFileS256, promptVersion, validatorVersion, null);
    }

    /** The same, with what of the person's message they typed. */
    public CaptureInfo withTyped(TypedWords t) {
        return new CaptureInfo(method, fallbackCause, modelId, modelFileS256, promptVersion, validatorVersion, t);
    }
}
