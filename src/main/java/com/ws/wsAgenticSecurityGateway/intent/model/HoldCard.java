package com.ws.wsAgenticSecurityGateway.intent.model;

/** Why the person is asked: the card the approvals panel shows (intent-authZ MVP, piece 8). First match wins. */
public enum HoldCard {
    /**
     * A tool that was reviewed but changed beyond its wording since (build order step 41): it counts as not reviewed
     * until an admin approves it again, and the card says so. Leads instead of {@link #UNLABELLED}.
     */
    CHANGED_TOOL("Uses a tool that changed since it was reviewed"),
    /** A tool nobody has reviewed (no label, or a label that doesn't match the tool). */
    UNLABELLED("Uses a tool nobody has reviewed"),
    /**
     * A change or a send the request asked for only on a condition the gateway can't check (build order step 68): the
     * person's card names the condition as they wrote it. Leads instead of {@link #QUESTION}.
     */
    CONDITION("Asked for only on a condition"),
    /** A change or a send the request only asked about ("did we rebook?"; build order step 68). */
    QUESTION("Only asked about"),
    /** An order while the request was research-only. */
    CHANGE_IN_RESEARCH("Change in a read-only request"),
    /** An order in a trade request (there is no confirm card in the MVP). */
    CHANGE_NOT_CONFIRMED("Change to confirm"),
    /** A send. */
    SEND("Send to confirm"),
    /**
     * Values a step reads that the request doesn't name, to add to the request (build order step 69): the card of an
     * ADD hold, and a reason on an exact action's card when another reason asks too.
     */
    ADD("Values to add to the request"),
    /** The request has used its allowance of steps: continue? */
    BUDGET("More steps needed"),
    /** An administrator's own approval rule, with no task fact behind it. */
    POLICY("An approval rule asks for the person");

    private final String adminLabel;

    HoldCard(String adminLabel) {
        this.adminLabel = adminLabel;
    }

    /**
     * What the card asks the person, in an admin's words, for the admins' list of waiting cards (engine plan, section
     * 19 step 12). The person's own card speaks to them in its own words.
     */
    public String adminLabel() {
        return adminLabel;
    }
}
