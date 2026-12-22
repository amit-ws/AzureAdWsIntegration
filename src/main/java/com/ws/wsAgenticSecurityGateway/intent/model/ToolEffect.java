package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * What a tool or skill does to the world, as its label states it.
 *
 * <p>Labels are written in the shipped labels file with these exact names (upper case); a handover belongs to skills only. A tool or skill with no label
 * has no effect at all: later checks treat it as unknown and ask a person, never guess. A prompt or resource only
 * reads, so its label always says READ (build order step 85).
 */
public enum ToolEffect {

    /** Looks something up and changes nothing (a price, a report, news). */
    READ,

    /** Changes something (an order, an update, a delete). */
    WRITE,

    /** Sends something to a person or system outside the gateway (an email, a message). */
    SEND,

    /**
     * Hands work to another agent (build order step 39): a skill of an agent with a gateway profile, which acts through
     * the gateway, where each of its steps is checked. The skill itself changes and sends nothing. It runs only when an
     * admin and a second admin marked that agent as acting only through the gateway; until then it is refused. Skills
     * only.
     */
    HANDOVER;

    /**
     * How strict each effect is, for "the strictest wins" and "looser than": a read, then a handover (it can lead to
     * changes and sends, each checked), then a change, then a send.
     */
    public int strictness() {
        return switch (this) {
            case READ -> 0;
            case HANDOVER -> 1;
            case WRITE -> 2;
            case SEND -> 3;
        };
    }
}
