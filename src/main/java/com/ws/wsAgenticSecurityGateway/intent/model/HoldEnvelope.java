package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.List;

/**
 * The exact, sealed record of a hold (intent-authZ MVP, piece 8), stored as canonical bytes with a keyed MAC (see
 * {@code HoldKeys}). Everything a decision about the hold reads comes from these verified bytes; the plain columns are
 * lookup copies that must match them. It never holds the person's words and never argument values: the held call's
 * arguments and its evaluated policy request are stored encrypted beside it, bound here by keyed fingerprints.
 *
 * <p>It deliberately holds no counts. When piece 9 runs an approved call it re-checks the call from scratch (fresh
 * task check, fresh facts), and that re-check reserves the step, the repeat count and any room for unnamed values
 * again.
 *
 * @param v          format version: 7 since build order step 113 (it records the values from earlier messages a held
 *                   step uses, and the one its card asks the person to pick); 6 since build order step 88 (a held step may also be a prompt or a resource read,
 *                   and a handover the other agent stopped partway has its own card); 5 since build order step 87 (a
 *                   held step may be a handover; it records the asking agent's own verified identity and the values
 *                   the person types again); 4 since build order step 74
 *                   (its flags say whether the value to type on the card wasn't one the person typed); 3 since build
 *                   order step 69 (a hold may be a value to add); 2 since build order step 35 (a hold records the
 *                   label it was checked with); 1 before, readable but with no label recorded
 * @param id         the hold id
 * @param tenant     the task's tenant
 * @param task       the task the hold belongs to, as verified when the step was decided
 * @param owner      the person who owns the task (the only one who may answer it)
 * @param kind       CALL, BUDGET or ADD
 * @param card       the card shown to the person
 * @param asks       every reason to ask that was true for this step, in card order
 * @param askedBy    the ids of the approval rules that asked, sorted (the rules a re-check may ask again)
 * @param reason     why the person is asked, in plain words with no values (from the card's reason)
 * @param capability what was called
 * @param actor      who called it (the first requester)
 * @param call       the held call's keyed fingerprints, or null when no call is held; an ADD hold's call has no
 *                   identity ({@code mac} is null), only the fingerprints of its encrypted copies
 * @param flags      what the approval card must show (outside content read, fallback, over the allowance, a broken
 *                   label) and the step's effect
 * @param label      the label the step was checked with (its id and version), or null when no label applied to it;
 *                   always null in format 1
 * @param retypeArg  the input the person must re-type when flagged (an order's quantity, a send's recipient), or null
 * @param correlationId the held step's correlation id (joins its decision records), or null
 * @param traceId    the held step's trace id (for the run's records), or null
 * @param add        for an ADD hold, the value to add (by its keyed identity in the request and the fingerprint of its
 *                   encrypted copy) and the values its waiting call needs; null for every other hold (and in formats 1
 *                   and 2)
 * @param iat        created, epoch seconds
 * @param exp        expires, epoch seconds
 * @param retypes    build order step 87: each value the person types again before the held step runs, in the card's
 *                   order, by a keyed fingerprint (never the value); empty for every other hold and in formats 1 to 4
 * @param earlier    build order step 113: the values from the person's earlier messages the held step uses, and the
 *                   one its card asks them to pick, by their places in the request's own list; null for a step that
 *                   uses none, for every other hold and in formats 1 to 6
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
        Add add,
        long iat,
        long exp,
        List<Retype> retypes,
        EarlierUse earlier) {

    public HoldEnvelope {
        retypes = retypes == null ? List.of() : List.copyOf(retypes);
    }

    /** A hold that uses no value from an earlier message: every hold before build order step 113. */
    public HoldEnvelope(int v, String id, String tenant, Task task, Owner owner, String kind, String card,
                        List<String> asks, List<String> askedBy, String reason, Capability capability, Actor actor,
                        Call call, Flags flags, Label label, String retypeArg, String correlationId, String traceId,
                        Add add, long iat, long exp, List<Retype> retypes) {
        this(v, id, tenant, task, owner, kind, card, asks, askedBy, reason, capability, actor, call, flags, label,
                retypeArg, correlationId, traceId, add, iat, exp, retypes, null);
    }

    /** A hold with no value to type again: every hold before build order step 87. */
    public HoldEnvelope(int v, String id, String tenant, Task task, Owner owner, String kind, String card,
                        List<String> asks, List<String> askedBy, String reason, Capability capability, Actor actor,
                        Call call, Flags flags, Label label, String retypeArg, String correlationId, String traceId,
                        Add add, long iat, long exp) {
        this(v, id, tenant, task, owner, kind, card, asks, askedBy, reason, capability, actor, call, flags, label,
                retypeArg, correlationId, traceId, add, iat, exp, List.of(), null);
    }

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
    public record Actor(String key, String agentId, String sessionId, boolean ownCredentials, String workload) {

        /** An actor with no verified identity of its own recorded: every hold before build order step 87. */
        public Actor(String key, String agentId, String sessionId, boolean ownCredentials) {
            this(key, agentId, sessionId, ownCredentials, null);
        }
    }

    /**
     * Build order step 87: one value the person types again before a held step runs.
     *
     * @param kind  what the value is (an address's kind, an amount of money with its currency, a door kind)
     * @param words what it is in plain words, for the card ("an account number")
     * @param mac   the keyed fingerprint of the value as it is compared, bound to this hold and its place on the card
     */
    public record Retype(String kind, String words, String mac) {
    }

    /**
     * Keyed fingerprints (see {@code HoldKeys}): {@code mac} is the call's identity in its task (capability + declared
     * arguments, labelled values compared the way the facts compare them); the other two bind the encrypted copies of
     * the exact arguments and the policy request to this hold.
     */
    public record Call(String mac, String argsMac, String pdpMac) {
    }

    /**
     * What the approval card must show, and the step's effect.
     *
     * @param pastedValue build order step 74: the value the person types on the card (how many, who gets it) isn't one
     *                    they typed, and their message had pasted text in it or its app didn't say what was typed;
     *                    false in holds of formats 1 to 3
     */
    public record Flags(boolean outsideContent, String outsideContentSource, boolean fallback, boolean budgetReached,
                        boolean labelBroken, String effect, boolean pastedValue) {

        /** Flags with no pasted value. */
        public Flags(boolean outsideContent, String outsideContentSource, boolean fallback, boolean budgetReached,
                     boolean labelBroken, String effect) {
            this(outsideContent, outsideContentSource, fallback, budgetReached, labelBroken, effect, false);
        }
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

    /**
     * The value an ADD hold asks to add to its request (build order step 69). Never the value itself: it is stored
     * encrypted beside the hold.
     *
     * @param key      the value's keyed identity within its request (one ADD hold per value per request)
     * @param valueMac the fingerprint binding the encrypted value to this hold
     * @param needs    when the hold carries a waiting call: the identities of every value that call needs, this one
     *                 among them, sorted (it runs once all of them are added); empty otherwise
     */
    public record Add(String key, String valueMac, List<String> needs) {
    }
}
