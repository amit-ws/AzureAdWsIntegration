package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * The answer to "can this step use this task?". Anything but {@link Result#VALID} means No valid task, so the step is
 * denied; the result says why, in a way that can be explained.
 *
 * @param result the answer
 * @param task   the verified task when its bytes could be trusted (VALID, STOPPED, REVOKED, SUPERSEDED, WRONG_OWNER,
 *               WRONG_TENANT, EXPIRED); null when there is no task or it can't be trusted (NONE, EDITED, TOKEN_MISMATCH)
 */
public record TaskCheck(Result result, StoredTask task) {

    /** Why a step can or can't use a task. */
    public enum Result {
        /** The task is intact, active, the caller's own, in their tenant, and not expired. */
        VALID,
        /** No task was referenced, or none exists with that id. */
        NONE,
        /** The stored task was changed after it was created (its bytes no longer match, or aren't a task). */
        EDITED,
        /** The token refers to a different version of the task than the one stored. */
        TOKEN_MISMATCH,
        /** The task was stopped (for example after a loop). */
        STOPPED,
        /** The task was revoked. */
        REVOKED,
        /**
         * The same person sent a newer message in the same conversation at the same door, which ended this request (build
         * order step 72). Its later steps are refused; only an action the person approves on one of its exact-action
         * cards still runs, once.
         */
        SUPERSEDED,
        /** The task belongs to someone else. */
        WRONG_OWNER,
        /** The task belongs to another tenant. */
        WRONG_TENANT,
        /** The task's lifetime is over. */
        EXPIRED,
        /**
         * The agent taking the step was handed another of the same person's requests after the token it presents, and
         * that request is still live (build order step 73): an agent can't pick which of a person's live requests a
         * step is checked against. Set by the step's checks, never by the store; the request itself is untouched.
         */
        AGENT_MOVED_ON,
        /**
         * No signed-in person is behind the step, or the request wasn't made by one (build order step 65): work with no
         * person behind it (automated jobs) is reserved and can't run yet.
         */
        NO_PERSON
    }

    public boolean isValid() {
        return result == Result.VALID;
    }

    public static TaskCheck of(Result result) {
        return new TaskCheck(result, null);
    }
}
