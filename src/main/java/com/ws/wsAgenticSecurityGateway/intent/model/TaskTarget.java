package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * One thing the person named (for example a company), with the place in their words that names it.
 *
 * @param value the target as tools expect it (for example a ticker code)
 * @param start where the naming text starts in the person's words (character offset, inclusive)
 * @param end   where it ends (exclusive)
 * @param prov  whether the value is the words themselves, or was mapped from them (a company name → its code)
 */
public record TaskTarget(String value, int start, int end, Provenance prov) {

    /** Where a value came from. */
    public enum Provenance {
        /** The value appears in the words as it is. */
        LITERAL,
        /** The value was mapped from the words (for example a company name to its ticker code). */
        MAPPED
    }
}
