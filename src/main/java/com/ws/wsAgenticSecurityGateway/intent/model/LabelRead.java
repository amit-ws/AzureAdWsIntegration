package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * The label one step was decided with, read once when the step first needed it (engine M3): every later read during
 * the same step gets this one, so an approval made while a step runs never changes the step halfway.
 *
 * @param label   the label that applied, or null when none did (nobody reviewed the tool or skill, or it is a prompt
 *                or resource, which are read by their kind)
 * @param changed when no label applied because the tool or skill changed beyond wording since its label was approved
 *                (build order step 41): that label, which decides nothing, so the step can say the tool changed and
 *                needs an admin's approval; else null
 */
public record LabelRead(StoredLabel label, StoredLabel changed) {

    /** A step with no label that applies. */
    public static final LabelRead NONE = new LabelRead(null, null);

    /** A step decided with this label, or with none. */
    public LabelRead(StoredLabel label) {
        this(label, null);
    }

    /** Whether the step's tool counts as unknown because it changed since its label was approved. */
    public boolean toolChanged() {
        return label == null && changed != null;
    }
}
