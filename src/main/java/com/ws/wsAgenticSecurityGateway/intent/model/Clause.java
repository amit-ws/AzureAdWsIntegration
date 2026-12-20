package com.ws.wsAgenticSecurityGateway.intent.model;

import com.fasterxml.jackson.annotation.JsonIgnore;

import java.util.List;

/**
 * One part of a request (build order step 64): one thing the person asked to be read, changed or sent, with the values
 * that go with it. The fields follow the parts of a request form a door's config pack names (what it's about, which way
 * it goes, how many, how much, who it goes to, a new value, who is told), so the record reads the same way for any
 * business. Every value points at the person's words.
 *
 * <p>For example "rebook AI 202 for 2 people to 18:30 and email me the new ticket" is two parts: a change of AI 202 (2,
 * the new time) and a send to the person.
 *
 * @param action     the config pack action of the form this part was read through (for example "rebook"); null when
 *                   no form named it
 * @param effect     what it does: read, change or send
 * @param polarity   asked to be done, or asked not to be done ("don't rebook yet"; build order step 67)
 * @param mood       asked outright, asked about ("did we rebook?") or asked on a condition ("if it's late"; build
 *                   order step 68)
 * @param targets    what it is about, each pointing at the words that name it
 * @param direction  which way a change goes, when the action has ways (a config pack's directions); null otherwise
 * @param amount     how much money, when the part names an amount; null otherwise
 * @param quantity   how many, when the part names a number of something; null otherwise
 * @param date       when, as written, when the part names a date or time; null otherwise
 * @param newValues  the new values it asks for, each with the target it is for
 * @param recipients who it goes to, for a send
 * @param audience   who is told, as the person named them ("the crew"), for a send whose server picks the people
 * @param scope      what a read with no target covers, as the person named it ("all open tickets"); null otherwise
 */
public record Clause(
        String action,
        Effect effect,
        Polarity polarity,
        Mood mood,
        List<TaskTarget> targets,
        TaskSlot direction,
        Money amount,
        TaskSlot quantity,
        TaskSlot date,
        List<NewValue> newValues,
        List<TaskSlot> recipients,
        TaskSlot audience,
        TaskSlot scope) {

    /** What a part does, in a config pack's own words. */
    public enum Effect {
        /** Looks something up and changes nothing. */
        READ,
        /** Changes something. */
        CHANGE,
        /** Sends something to a person or a system outside the gateway. */
        SEND
    }

    /** Whether the person asked for it to be done or not to be done. */
    public enum Polarity {
        DO,
        DO_NOT
    }

    /** How the person asked. */
    public enum Mood {
        /** Asked outright. */
        PLAIN,
        /** Asked about, not asked to be done. */
        QUESTION,
        /** Asked to be done only if something holds. */
        CONDITION
    }

    /**
     * A new value the person asked for, with the target it is for ("move AI 202 to gate B12": target AI 202, value
     * B12), and the place in the words that names the value.
     */
    public record NewValue(String target, String value, int start, int end) {
    }

    /** Whether this part is asked to be done (not asked not to be done). */
    @JsonIgnore
    public boolean asked() {
        return polarity == Polarity.DO;
    }
}
