package com.ws.wsAgenticSecurityGateway.intent.capture;

import java.util.List;

/**
 * The model's answer as the gateway reads it, whichever request form the reader filled in (build order step 77): each
 * form's own field names and mode words are read into these parts by the form itself ({@link CaptureForm#read}). The
 * model only copies quotes from the person's words; code finds them, computes positions and reads numbers itself.
 * Nothing here is trusted until {@link CaptureValidator} has checked it.
 *
 * @param mode           {@value #READ}, {@value #CHANGE} or {@value #UNCLEAR}; null when the form's answer gave a
 *                       mode the form doesn't have
 * @param targets        the values named for what the request is about, each with the value the reader wrote for it
 *                       and the exact words that name it
 * @param unnamedTargets true when the person referred to such values without naming them
 * @param direction      the way a change goes and the word that says it, or null
 * @param quantity       how many, as written, or null
 * @param sendAsked      true when the person asked for something to be sent
 * @param recipient      who to send to, as written, or null
 */
public record CaptureOutput(
        String mode,
        List<Target> targets,
        Boolean unnamedTargets,
        Pick direction,
        Quote quantity,
        Boolean sendAsked,
        Quote recipient) {

    /** The request only reads (questions included). */
    public static final String READ = "READ";
    /** The request asks for a change to be made. */
    public static final String CHANGE = "CHANGE";
    /** The reader couldn't tell what the request asks. */
    public static final String UNCLEAR = "UNCLEAR";

    /** A value named for what the request is about: the value the reader wrote, and the exact words that name it. */
    public record Target(String value, String quote) {
    }

    /** One of a set of values (a way a change goes) and the exact word that says it. */
    public record Pick(String value, String quote) {
    }

    /** Exact words from the message. */
    public record Quote(String quote) {
    }
}
