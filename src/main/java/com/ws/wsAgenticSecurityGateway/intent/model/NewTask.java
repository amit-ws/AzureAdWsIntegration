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
        String traceIdHint) {
}
