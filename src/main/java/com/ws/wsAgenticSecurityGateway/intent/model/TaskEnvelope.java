package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * Everything the task's fingerprint covers. It is stored as exact canonical bytes, and every check re-hashes those
 * bytes and reads the owner, tenant and expiry back from them, so editing any of these in the database is detected.
 *
 * <p>The person's words are not in here, only their fingerprint ({@link #wordsS256}); the words are kept encrypted
 * next to it. Status and per-task state are not in here either: they change during the task's life.
 *
 * @param v         format version (3 since build order step 65)
 * @param id        the task id
 * @param tenant    the tenant the task belongs to
 * @param owner     who the task belongs to and which front door it came through
 * @param turnId    the console turn the task was captured for
 * @param wordsS256 fingerprint of the person's exact words (unpadded base64url SHA-256 of their UTF-8 bytes)
 * @param task      the typed task
 * @param iat       when the task was created (epoch seconds)
 * @param exp       when the task expires (epoch seconds); fixed at creation, never extended. Only a request read with
 *                  its plan (build order step 114) ends when the person's answer to it says, or with its waiting card
 * @param seal      who the request came from, the door and conversation it belongs to, the form it was read with and
 *                  the key that sealed it (build order step 65); null only in requests of earlier formats
 */
public record TaskEnvelope(
        int v,
        String id,
        String tenant,
        Owner owner,
        String turnId,
        String wordsS256,
        TaskSpec task,
        long iat,
        long exp,
        Seal seal) {

    /** A request of an earlier format, with no seal (tests and samples build these). */
    public TaskEnvelope(int v, String id, String tenant, Owner owner, String turnId, String wordsS256, TaskSpec task,
                        long iat, long exp) {
        this(v, id, tenant, owner, turnId, wordsS256, task, iat, exp, null);
    }

    /**
     * The person the task belongs to.
     *
     * @param sub   the person's id at their sign-in provider (the same id every later step carries as its root)
     * @param idp   the sign-in provider that issued it
     * @param azp   the front door the words came through (the console's client id)
     * @param email the person's email, used when they say "send it to me"; may be null
     */
    public record Owner(String sub, String idp, String azp, String email) {
    }

    /**
     * Where the request came from and what sealed it (build order step 65). It is inside the bytes the fingerprint
     * covers, and so inside what every step's token seals: none of it changes without the request reading as edited.
     *
     * @param source       who made the request: a signed-in person; automated jobs are reserved and can't make one yet
     * @param door         the id of the door record the words came through (the app it stands for is the owner's
     *                     front door; one app keeps one door record, removed and added again); null when the gateway
     *                     knew no door for it
     * @param conversation the conversation the request belongs to; null when its door sent none (tracked since build
     *                     order step 72)
     * @param sentAt       when the door received the person's message, in epoch milliseconds, which orders a
     *                     conversation's requests by the person's messages (a request read later than a newer one's is
     *                     still the older); null when the door sent none, or in a request stored before build order
     *                     step 72 (then they are ordered by when they were made); left out of the stored bytes
     *                     when null, so a request with no conversation is stored as before
     * @param form         the fingerprint of the form the request was read with: the reader's prompt and the door's
     *                     request forms in force
     * @param key          the id of the tenant key that sealed the request's words and its first status; the store
     *                     keeps the same id beside the request, and the two must agree
     */
    public record Seal(Source source, String door, String conversation,
                       @com.fasterxml.jackson.annotation.JsonInclude(
                               com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL) Long sentAt,
                       String form, String key) {
    }

    /** Who a request came from (build order step 65). */
    public enum Source {
        /** A person signed in at a door. */
        PERSON,
        /** A job that runs with no person behind it: reserved, never stored, and refused if one is ever read. */
        AUTOMATED_JOB
    }
}
