package com.ws.wsAgenticSecurityGateway.intent.model;

/** Why the person is asked: the card the approvals panel shows (intent-authZ MVP, piece 8). First match wins. */
public enum HoldCard {
    /**
     * The steps of a big goal, to fill in and confirm before the request runs anything (build order step 114): the
     * card of a PLAN hold. Until it's answered nothing else asks, so it leads every other reason.
     */
    PLAN("Plan to confirm"),
    /**
     * Work handed to another agent (build order step 87): the card shows the exact message, and the person types again
     * each value in it the request doesn't have. Leads every other reason.
     */
    HANDOVER("Work handed to another agent"),
    /**
     * A tool that was reviewed but changed beyond its wording since (build order step 41): it counts as not reviewed
     * until an admin approves it again, and the card says so. Leads instead of {@link #UNLABELLED}.
     */
    CHANGED_TOOL("Uses a tool that changed since it was reviewed"),
    /** A tool nobody has reviewed (no label, or a label that doesn't match the tool). */
    UNLABELLED("Uses a tool nobody has reviewed"),
    /**
     * A reviewed tool used with an input its label gives no role (build order step 83): the card names the input. Leads
     * after an unreviewed tool, before what the request only asked about.
     */
    UNCOVERED_INPUT("Uses an input nobody has reviewed"),
    /**
     * A change or a send the request asked for only on a condition the gateway can't check (build order step 68): the
     * person's card names the condition as they wrote it. Leads instead of {@link #QUESTION}.
     */
    CONDITION("Asked for only on a condition"),
    /** A change or a send the request only asked about ("did we rebook?"; build order step 68). */
    QUESTION("Only asked about"),
    /**
     * A change while the request only asked for information. A card's name is stored with every hold and sealed in it,
     * so it never changes (build order step 79), and this one keeps its first wording.
     */
    CHANGE_IN_RESEARCH("Change in a read-only request"),
    /** A change the request asked for, which the person confirms. */
    CHANGE_NOT_CONFIRMED("Change to confirm"),
    /**
     * A send to someone the request didn't name (build order step 91): the person types the recipient again before it
     * runs, as a bank confirms a new payee. Leads instead of {@link #SEND}.
     */
    NEW_RECIPIENT("Send to someone the request didn't name"),
    /** A send. */
    SEND("Send to confirm"),
    /**
     * A reviewed step whose search words or free text carry an address, or an amount of money, the request doesn't
     * include (build order step 86). Leads only when nothing else asks: a change or a send says it in its reason.
     */
    FREE_TEXT("Free text carries an address or an amount"),
    /**
     * Values a step reads that the request doesn't name, to add to the request (build order step 69): the card of an
     * ADD hold, and a reason on an exact action's card when another reason asks too.
     */
    ADD("Values to add to the request"),
    /** The request has used its allowance of steps: continue? */
    BUDGET("More steps needed"),
    /** An administrator's own approval rule, with no task fact behind it. */
    POLICY("An approval rule asks for the person"),
    /**
     * Work handed to another agent that stopped partway, needing more information or a sign-in from the person (build
     * order step 88): the card shows what the other agent said, and the person's reply goes to it as the next message
     * on the same task. It is the card's only reason, so it comes last and never leads another.
     */
    PEER_INTERRUPTED("Another agent stopped partway and needs the person"),
    /**
     * A read of something that came back in an earlier answer of the request, not from the person's words (build order
     * step 98): the read ran, and its answer waits until the person releases it to the agent that asked, once. It is
     * the card's only reason, so it comes last and never leads another.
     */
    ANSWER_HELD("An answer waiting for the person to release it");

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
