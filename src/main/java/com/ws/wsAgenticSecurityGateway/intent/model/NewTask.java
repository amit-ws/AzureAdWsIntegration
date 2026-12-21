package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * What is needed to store a new task.
 *
 * @param tenant        the tenant (required)
 * @param ownerSub      the person's id at their sign-in provider (required)
 * @param ownerIdp      the sign-in provider (required)
 * @param frontDoorAzp  the console's client id the words came through (required)
 * @param ownerEmail    the person's email, if their sign-in carries one
 * @param ownerUsername the person's user name, for display only
 * @param turnId        the console turn (required; at most 64 plain characters)
 * @param words         the person's exact words (required; at most 4 KB)
 * @param task          the typed task (required)
 * @param traceIdHint   the request's trace id, for linking screens only; never used as a key
 * @param watchOnly     captured by a Watch only step (M0b): the person's screens answer as Off until On uses it
 * @param captureMs     how long the capture of the words took, in milliseconds, or null
 * @param captureMode   the state of the step that captured it (OFF, WATCH or ON), or null
 * @param source        who the request came from (build order step 65): a person; the store refuses any other
 * @param doorId        the id of the door the words came through, or null when no door is known
 * @param conversation  the conversation the request belongs to, or null when its door sent none
 * @param sentAt        when the door received the person's message (epoch milliseconds), or null when it sent none
 * @param formDigest    the fingerprint of the form the request was read with, or null when not known
 */
public record NewTask(
        String tenant,
        String ownerSub,
        String ownerIdp,
        String frontDoorAzp,
        String ownerEmail,
        String ownerUsername,
        String turnId,
        String words,
        TaskSpec task,
        String traceIdHint,
        boolean watchOnly,
        Integer captureMs,
        String captureMode,
        TaskEnvelope.Source source,
        String doorId,
        String conversation,
        Long sentAt,
        String formDigest) {

    /** A request with no message time (tests, and doors that send none). */
    public NewTask(String tenant, String ownerSub, String ownerIdp, String frontDoorAzp, String ownerEmail,
                   String ownerUsername, String turnId, String words, TaskSpec task, String traceIdHint,
                   boolean watchOnly, Integer captureMs, String captureMode, TaskEnvelope.Source source, String doorId,
                   String conversation, String formDigest) {
        this(tenant, ownerSub, ownerIdp, frontDoorAzp, ownerEmail, ownerUsername, turnId, words, task, traceIdHint,
                watchOnly, captureMs, captureMode, source, doorId, conversation, null, formDigest);
    }

    /** A person's request with no door or form recorded (tests and samples). */
    public NewTask(String tenant, String ownerSub, String ownerIdp, String frontDoorAzp, String ownerEmail,
                   String ownerUsername, String turnId, String words, TaskSpec task, String traceIdHint,
                   boolean watchOnly, Integer captureMs, String captureMode) {
        this(tenant, ownerSub, ownerIdp, frontDoorAzp, ownerEmail, ownerUsername, turnId, words, task, traceIdHint,
                watchOnly, captureMs, captureMode, TaskEnvelope.Source.PERSON, null, null, null, null);
    }

    /** A task captured in On, with no capture timing (the form used before M0b's Watch only). */
    public NewTask(String tenant, String ownerSub, String ownerIdp, String frontDoorAzp, String ownerEmail,
                   String ownerUsername, String turnId, String words, TaskSpec task, String traceIdHint) {
        this(tenant, ownerSub, ownerIdp, frontDoorAzp, ownerEmail, ownerUsername, turnId, words, task, traceIdHint,
                false, null, null);
    }
}
