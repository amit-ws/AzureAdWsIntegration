package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import java.util.List;

/**
 * What the gateway found when it checked an agent card's signatures (engine plan section 19, Step 40).
 *
 * <ul>
 *   <li><b>VERIFIED:</b> a signature checks out with a key the gateway trusts, over the card as served.</li>
 *   <li><b>UNSIGNED:</b> the card carries no signature.</li>
 *   <li><b>UNVERIFIABLE:</b> the card is signed, but the signature can't be checked: an algorithm or key the gateway
 *       doesn't accept, a key it doesn't know or can't fetch, or a card older than A2A 1.0 whose signature fails the
 *       strict check (signers of that line used another JSON form). Shown, and treated as unsigned.</li>
 *   <li><b>BAD:</b> a key the gateway trusts was found for an A2A 1.0 card and the card doesn't match its signature.
 *       Only this outcome blocks the card's skills.</li>
 * </ul>
 *
 * @param status   the outcome
 * @param reason   what it means, in plain words, for the people who read the Agents page
 * @param kid      the key named by the signature that decided, when there is one
 * @param alg      that signature's algorithm, when there is one
 * @param signedBy for a verified card, the thumbprints (RFC 7638, SHA-256) of the keys whose signatures check out, in
 *                 order; empty otherwise. A skill's version includes them, so a card newly signed, signed by another
 *                 key or no longer verified sends its skills back to review.
 */
public record CardSignature(Status status, String reason, String kid, String alg, List<String> signedBy) {

    public enum Status { VERIFIED, UNSIGNED, UNVERIFIABLE, BAD }

    static final String NO_SIGNATURE = "The card carries no signature.";

    public CardSignature {
        signedBy = signedBy == null ? List.of() : List.copyOf(signedBy);
    }

    public static CardSignature unsigned() {
        return new CardSignature(Status.UNSIGNED, NO_SIGNATURE, null, null, List.of());
    }

    static CardSignature unverifiable(String reason, String kid, String alg) {
        return new CardSignature(Status.UNVERIFIABLE, reason, kid, alg, List.of());
    }

    /** Whether the card's skills are blocked: only a bad signature blocks them. */
    public boolean blocks() {
        return status == Status.BAD;
    }

    public boolean verified() {
        return status == Status.VERIFIED;
    }
}
