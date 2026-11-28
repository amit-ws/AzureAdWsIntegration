package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * Everything the task's fingerprint covers. It is stored as exact canonical bytes, and every check re-hashes those
 * bytes and reads the owner, tenant and expiry back from them, so editing any of these in the database is detected.
 *
 * <p>The person's words are not in here, only their fingerprint ({@link #wordsS256}); the words are kept encrypted
 * next to it. Status and per-task state are not in here either: they change during the task's life.
 *
 * @param v         format version (1)
 * @param id        the task id
 * @param tenant    the tenant the task belongs to
 * @param owner     who the task belongs to and which front door it came through
 * @param turnId    the console turn the task was captured for
 * @param wordsS256 fingerprint of the person's exact words (unpadded base64url SHA-256 of their UTF-8 bytes)
 * @param task      the typed task
 * @param iat       when the task was created (epoch seconds)
 * @param exp       when the task expires (epoch seconds); fixed at creation, never extended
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
        long exp) {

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
}
