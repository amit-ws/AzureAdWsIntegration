package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * A single value the person gave (a side, a quantity, a recipient), with the place in their words it came from.
 *
 * @param value the value (a quantity is kept as text, for example {@code "10"}; compare quantities as numbers)
 * @param start where it starts in the person's words (character offset, inclusive)
 * @param end   where it ends (exclusive)
 */
public record TaskSlot(String value, int start, int end) {
}
