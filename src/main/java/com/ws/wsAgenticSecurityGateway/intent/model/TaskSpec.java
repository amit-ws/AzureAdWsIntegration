package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.List;

/**
 * The typed task: what the person asked for, written once from their words (piece 4) and then checked against every
 * step (piece 7). It holds no instructions, only facts the rules compare with.
 *
 * @param mode      read only, or a change
 * @param open      true when the person referred to things without naming them ("EV stocks", "its peers"), or when
 *                  the fallback applies: reads of up to a fixed number of distinct targets are allowed
 * @param targets   what the person named, each pointing at their words (empty for an open task that named nothing)
 * @param side      the buy/sell direction, when the person gave one
 * @param quantity  the amount, when the person gave one
 * @param sendAsked true when the person asked for something to be sent
 * @param recipient who to send to, when the person said ({@code me} = the person themselves)
 * @param capture   how this task was written
 */
public record TaskSpec(
        TaskMode mode,
        boolean open,
        List<TaskTarget> targets,
        TaskSlot side,
        TaskSlot quantity,
        boolean sendAsked,
        TaskSlot recipient,
        CaptureInfo capture) {
}
