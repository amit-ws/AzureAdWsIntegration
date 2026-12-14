package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * The label one step was decided with, read once when the step first needed it (engine M3): every later read during
 * the same step gets this one, so an approval made while a step runs never changes the step halfway.
 *
 * @param label the label that applied, or null when none did (nobody reviewed the tool or skill, or it is a prompt
 *              or resource, which are read by their kind)
 */
public record LabelRead(StoredLabel label) {

    /** A step with no label that applies. */
    public static final LabelRead NONE = new LabelRead(null);
}
