package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * A value the person excluded ("everything except AI 202"; build order step 67): a step carrying it never passes.
 *
 * @param role  the part of a request the value is for, as a config pack names parts ("target", "recipient")
 * @param value the value as tools expect it
 * @param start where the words naming it start (character offset, inclusive)
 * @param end   where they end (exclusive)
 */
public record ExcludedValue(String role, String value, int start, int end) {
}
