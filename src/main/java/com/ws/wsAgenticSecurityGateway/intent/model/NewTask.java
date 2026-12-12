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
        String captureMode) {

    /** A task captured in On, with no capture timing (the form used before M0b's Watch only). */
    public NewTask(String tenant, String ownerSub, String ownerIdp, String frontDoorAzp, String ownerEmail,
                   String ownerUsername, String turnId, String words, TaskSpec task, String traceIdHint) {
        this(tenant, ownerSub, ownerIdp, frontDoorAzp, ownerEmail, ownerUsername, turnId, words, task, traceIdHint,
                false, null, null);
    }
}
