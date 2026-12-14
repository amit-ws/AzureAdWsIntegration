package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.List;

/**
 * The exact, sealed record of a hold (intent-authZ MVP, piece 8), stored as canonical bytes with a keyed MAC (see
 * {@code HoldKeys}). Everything a decision about the hold reads comes from these verified bytes; the plain columns are
 * lookup copies that must match them. It never holds the person's words and never argument values: the held call's
 * arguments and its evaluated policy request are stored encrypted beside it, bound here by keyed fingerprints.
 *
 * <p>It deliberately holds no counts. When piece 9 runs an approved call it re-checks the call from scratch (fresh
 * task check, fresh facts), and that re-check reserves the step, the repeat count and any company room again.
 *
 * @param v          format version: 2 since build order step 35 (a hold records the label it was checked with); 1
 *                   before, readable but with no label recorded
 * @param id         the hold id
 * @param tenant     the task's tenant
 * @param task       the task the hold belongs to, as verified when the step was decided
 * @param owner      the person who owns the task (the only one who may answer it)
 * @param kind       CALL or BUDGET
 * @param card       the card shown to the person
 * @param asks       every reason to ask that was true for this step, in card order
 * @param askedBy    the ids of the approval rules that asked, sorted (the rules a re-check may ask again)
 * @param reason     why the person is asked, in plain words with no values (from the card's reason)
 * @param capability what was called
 * @param actor      who called it (the first requester)
 * @param call       the held call's keyed fingerprints, or null when no call is held
 * @param flags      what the approval card must show (outside content read, fallback, over the allowance, a broken
 *                   label) and the step's effect
 * @param label      the label the step was checked with (its id and version), or null when no label applied to it;
 *                   always null in format 1
 * @param retypeArg  the input the person must re-type when flagged (an order's quantity, a send's recipient), or null
 * @param correlationId the held step's correlation id (joins its decision records), or null
 * @param traceId    the held step's trace id (for the run's records), or null
 * @param iat        created, epoch seconds
 * @param exp        expires, epoch seconds
 */
public record HoldEnvelope(
        int v,
        String id,
        String tenant,
        Task task,
        Owner owner,
        String kind,
        String card,
        List<String> asks,
        List<String> askedBy,
        String reason,
        Capability capability,
        Actor actor,
        Call call,
        Flags flags,
        Label label,
        String retypeArg,
        String correlationId,
        String traceId,
        long iat,
        long exp) {

    public record Task(String id, String s256) {
    }

    public record Owner(String sub, String idp) {
    }

    public record Capability(String type, String publicName, String server, String original, String protocol) {
    }

    /**
     * @param ownCredentials whether the agent's own session carried its own credentials for the server, which a run
     *                       outside that session (piece 9) can't use: piece 9 must refuse rather than run it with
     *                       different credentials
     */
    public record Actor(String key, String agentId, String sessionId, boolean ownCredentials) {
    }

    /**
     * Keyed fingerprints (see {@code HoldKeys}): {@code mac} is the call's identity in its task (capability + declared
     * arguments, labelled values compared the way the facts compare them); the other two bind the encrypted copies of
     * the exact arguments and the policy request to this hold.
     */
    public record Call(String mac, String argsMac, String pdpMac) {
    }

    public record Flags(boolean outsideContent, String outsideContentSource, boolean fallback, boolean budgetReached,
                        boolean labelBroken, String effect) {
    }

    /**
     * The label a held step was checked with (build order step 35): an approved run of the step runs only while that
     * same label, at that same version, applies to its tool where the tool is now.
     *
     * @param id      the label's id
     * @param version the label's version when the step was checked
     */
    public record Label(String id, int version) {
    }
}
