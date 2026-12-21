package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * What one input of a tool is for, as its label says (build order step 83; engine plan M14, labels v2). Every input of
 * a reviewed tool is meant to have one. An input with none is not understood, so a call that gives it a value waits for
 * the person first (rule 45), and a tool that only gains an optional input keeps working for the calls that leave it
 * out.
 *
 * <p>Whether a value in an input counts as understood, by the input's role:
 * <ul>
 *   <li>TARGET, ACTION, QUANTITY, AMOUNT, RECIPIENT and DESTINATION: only on the input the label's checks read for
 *       that job (its target, side, quantity or recipient input). The same role on any other input is read by no check
 *       yet, so a value there asks.</li>
 *   <li>NEW_VALUE and AUDIENCE: read by no check yet (build order step 84 pairs each with its own target), so a value
 *       there asks.</li>
 *   <li>SCOPE, QUERY, PAYLOAD, PAGE_SIZE and IGNORABLE: understood. They shape what a read returns or what a send
 *       carries, never what a call acts on or who receives it; scope and free text get checks of their own later
 *       (build order steps 84 and 86).</li>
 *   <li>PINNED: understood only with the one value its label fixes; another value is refused, and leaving it out is
 *       fine (the tool's own default applies).</li>
 *   <li>FORBIDDEN: never; a value there is refused.</li>
 * </ul>
 */
public enum LabelRole {
    /** What the call acts on. */
    TARGET,
    /** Which way a change goes. */
    ACTION,
    /** An amount of money, with its unit. */
    AMOUNT,
    /** How many. */
    QUANTITY,
    /** The value a change sets. */
    NEW_VALUE,
    /** Who receives a send. */
    RECIPIENT,
    /** A group the server addresses for a target. */
    AUDIENCE,
    /** Where something goes: an address, a link, an account. */
    DESTINATION,
    /** How wide a read is: a range, a kind or a period of results. */
    SCOPE,
    /** A search or a question. */
    QUERY,
    /** Content the call carries. */
    PAYLOAD,
    /** An input the label fixes to one value. */
    PINNED,
    /** An input a call must never use. */
    FORBIDDEN,
    /** An input that doesn't change what a call does: a format, an order, a detail level. */
    IGNORABLE,
    /** How many results, or which page. */
    PAGE_SIZE;

    /** Whether a value in an input with this role is understood with no check reading that input. */
    public boolean understoodAlone() {
        return this == SCOPE || this == QUERY || this == PAYLOAD || this == PAGE_SIZE || this == IGNORABLE;
    }
}
