package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * What a tool or skill does to the world, as its label states it.
 *
 * <p>Labels are written in the shipped labels file with these exact names (upper case). A tool or skill with no label
 * has no effect at all: later checks treat it as unknown and ask a person, never guess. (Prompts and resources are
 * never labelled in the MVP; they count as reads.)
 */
public enum ToolEffect {

    /** Looks something up and changes nothing (a price, a report, news). */
    READ,

    /** Changes something (an order, an update, a delete). */
    WRITE,

    /** Sends something to a person or system outside the gateway (an email, a message). */
    SEND
}
