package com.ws.wsAgenticSecurityGateway.audit.constants;

public enum AuditEventType {

    OAUTH2_AUTH_SUCCESS,
    OAUTH2_AUTH_FAILURE,
    OAUTH2_TOKEN_CLASSIFICATION_OVERRIDE,

    SERVER_SESSION_INITIALIZED,
    SERVER_SESSION_DISCONNECTED,
    SERVER_SESSION_IDLE_REAPED,
    SERVER_REQUEST_REJECTED,
    SERVER_TOOLS_LIST_REQUESTED,
    SERVER_RESOURCES_LIST_REQUESTED,
    SERVER_PROMPTS_LIST_REQUESTED,
    SERVER_TOOL_INVOCATION,
    SERVER_RESOURCE_READ,
    SERVER_NOTIFICATION_RECEIVED,

    CLIENT_SESSION_INITIALIZED,
    CLIENT_SESSION_DISCONNECTED,
    CLIENT_HEALTH_CHECK_FAILED,
    CLIENT_SESSION_LOST,
    CLIENT_SESSION_RECONNECTED,
    CLIENT_TOOLS_LIST_FETCHED,
    CLIENT_RESOURCES_LIST_FETCHED,
    CLIENT_PROMPTS_LIST_FETCHED,
    CLIENT_TOOL_INVOCATION,
    CLIENT_RESOURCE_READ,
    CLIENT_NOTIFICATION_RECEIVED,

    REGISTRY_CAPABILITY_REGISTERED,
    REGISTRY_CAPABILITY_UPDATED,
    REGISTRY_CAPABILITY_REMOVED,
    REGISTRY_BULK_LOAD,
    REGISTRY_SERVER_REFRESH,
    REGISTRY_NOTIFICATION_BROADCAST,

    ORCHESTRATION_TOOL_EXTRACTED,
    ORCHESTRATION_REGISTRY_LOOKUP,
    ORCHESTRATION_RESPONSE_RETURNED,
    ORCHESTRATION_ERROR,

    STS_TOKEN_MINTED,
    STS_KEY_ROTATED,
    STS_KEY_RETIRED,

    /** A tenant's data key was rotated (build order step 55): a new key seals what's new; the old one still opens. */
    GATEWAY_KEY_ROTATED,
    /** A tenant's report-signing key was made or rotated (build order step 57): it signs saved run report files. */
    REPORT_SIGNING_KEY_ROTATED,

    PDP_EVALUATION_REQUESTED,
    PDP_DECISION_RENDERED,

    PDP_POLICY_CREATED,
    PDP_POLICY_UPDATED,
    PDP_POLICY_DELETED,
    PDP_POLICY_TOGGLED,
    PDP_POLICY_VALIDATED,
    PDP_ENGINE_RELOADED,

    PDP_LLM_CHAT_REQUESTED,
    PDP_LLM_CHAT_COMPLETED,

    PDP_CUSTOM_ATTR_CREATED,
    PDP_CUSTOM_ATTR_UPDATED,
    PDP_CUSTOM_ATTR_DELETED,
    PDP_CUSTOM_ATTR_TOGGLED,

    SERVER_CONFIG_CREATED,
    SERVER_CONFIG_UPDATED,
    SERVER_CONFIG_DELETED,
    SERVER_CONFIG_TESTED,

    AGENT_REGISTERED,
    AGENT_APPROVED,
    AGENT_BLOCKED,
    AGENT_DEPROVISIONED,
    AGENT_CONNECTION_REJECTED,
    SESSION_IDENTITY_MISMATCH,

    HUMAN_USER_APPROVED,
    HUMAN_USER_BLOCKED,
    HUMAN_USER_UNBLOCKED,
    NHI_IDENTITY_APPROVED,
    NHI_IDENTITY_BLOCKED,
    NHI_IDENTITY_UNBLOCKED,
    HUMAN_CONNECTION_REJECTED,
    NHI_CONNECTION_REJECTED,
    AGENT_PENDING_REJECTED,
    BLOCKED_SESSION_TERMINATED,

    CAPABILITY_ACCESS_GRANTED,
    CAPABILITY_ACCESS_DENIED,
    CAPABILITY_PROFILE_CREATED,
    CAPABILITY_PROFILE_UPDATED,
    CAPABILITY_PROFILE_DELETED,
    CAPABILITY_PROFILE_ASSIGNED,
    CAPABILITY_PROFILE_UNASSIGNED,

    AUTH_CONFIG_CREATED,
    AUTH_CONFIG_UPDATED,
    AUTH_CONFIG_DELETED,
    AUTH_MODE_CHANGED,
    AUTH_CONFIG_VALIDATED,
    AUTH_CONFIG_VALIDATION_FAILED,
    AUTH_JWKS_REFRESHED,
    AUTH_GRACE_PERIOD_STARTED,
    AUTH_GRACE_PERIOD_ENDED,

    SYSTEM_STARTUP,
    SYSTEM_SHUTDOWN,
    SYSTEM_ERROR,

    // Intent-authZ MVP, piece 8: steps held for a person's approval (gateway_audit_log only)
    INTENT_HOLD_CREATED,
    INTENT_HOLD_REUSED,
    INTENT_HOLD_REFUSED,
    INTENT_HOLD_EXPIRED,

    // Intent-authZ MVP, piece 9: the person's answers, and the one run of an approved call
    INTENT_HOLD_ANSWERED,
    INTENT_HOLD_ANSWER_REFUSED,
    INTENT_HOLD_RUN,

    // Build order step 71: a step that got the kept answer of a call the person approved, while they finished the
    // answer (nothing was sent again)
    INTENT_HOLD_SERVED,

    // Intent-authZ MVP, piece 13: a person's request was captured (its safe summary, for the dashboard's task card)
    INTENT_TASK_CREATED,

    // Intent-authZ MVP, piece 14: a dashboard tool run or resource read refused while intent is on (a side door)
    INTENT_SIDE_DOOR_REFUSED,

    // Intent engine M0b: a person's request was stopped (a step repeated too often, the person's Stop, or a step that
    // ran while task checks were off), and a waiting card withdrawn because its request took a step with checks off
    INTENT_TASK_STOPPED,
    INTENT_HOLD_WITHDRAWN,

    // Intent engine M0b: a dashboard tool run or resource read that went ahead in Watch only, and that On would have
    // refused (a side door, watched)
    INTENT_SIDE_DOOR_WATCHED,

    // Intent engine M0b: refused calls to the admin routes, counted per reason, caller address and minute
    ADMIN_CALL_REFUSED,

    // Build order step 2: a machine client used the admin routes with its own sign-in (one record per sign-in it holds)
    ADMIN_MACHINE_SIGNED_IN,

    // Intent engine M0b: a tenant's stored intent state disagrees with its own history (changed outside the gateway);
    // the history keeps deciding
    INTENT_MODE_OUTSIDE_CHANGE,

    // Intent engine M0b: an admin changed a tenant's intent state (Off, Watch only or On); the state history is the
    // record that decides, this row mirrors it into the audit trail
    INTENT_MODE_CHANGED,

    // Build order step 44: an admin added, changed, removed or brought back one of a tenant's doors (a sign-in app with
    // its own intent setting); the door's history is the record that decides, this row mirrors it
    INTENT_DOOR_CHANGED,

    // Build order step 44: a tenant's stored door disagrees with its own history (changed outside the gateway); the
    // history keeps deciding
    INTENT_DOOR_OUTSIDE_CHANGE,

    // Build order step 45: an admin installed a config pack on a door, approved some of its items, or removed it; the
    // items' history is the record, this row mirrors it
    INTENT_PACK_CHANGED,

    // Build order step 45: approved config pack items stopped deciding, because a label they rely on stopped deciding
    // as when they were approved
    INTENT_PACK_ITEMS_SUSPENDED,

    // Build order step 45: suspended config pack items decide again, their labels deciding as when they were approved
    INTENT_PACK_ITEMS_RESUMED,

    // Intent engine M0b: an admin opened a run's report, or saved it as a file; written before the report is sent, so
    // every look at a person's request is on record
    INTENT_RUN_REPORT_VIEWED,
    INTENT_RUN_REPORT_SAVED,

    // Build order step 57: an admin checked the tenant's chain of decision and approval records, or a saved run report
    // file; each is chained itself
    INTENT_RECORDS_CHECKED,
    INTENT_RUN_REPORT_CHECKED
}
