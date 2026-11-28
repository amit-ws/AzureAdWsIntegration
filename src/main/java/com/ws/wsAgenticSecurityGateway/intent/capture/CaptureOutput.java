package com.ws.wsAgenticSecurityGateway.intent.capture;

import java.util.List;

/**
 * The model's answer, exactly as the fixed output form ({@code intent/capture-schema-v1.json}) allows. The model
 * only copies quotes from the person's words; code finds them, computes positions and reads numbers itself.
 * Nothing here is trusted until {@link CaptureValidator} has checked it.
 *
 * @param mode           READ, WRITE or UNCLEAR
 * @param targets        the companies named, each with its code and the words that name it
 * @param unnamedTargets true when the person referred to companies without naming them
 * @param side           the buy/sell direction and the word that says it, or null
 * @param quantity       the number of shares as written, or null
 * @param sendAsked      true when the person asked for something to be sent
 * @param recipient      who to send to, as written, or null
 */
public record CaptureOutput(
        String mode,
        List<Target> targets,
        Boolean unnamedTargets,
        Side side,
        Quote quantity,
        Boolean sendAsked,
        Quote recipient) {

    /** A named company: its code, and the exact words that name it. */
    public record Target(String value, String quote) {
    }

    /** A buy/sell direction and the exact word that says it. */
    public record Side(String value, String quote) {
    }

    /** Exact words from the message. */
    public record Quote(String quote) {
    }
}
