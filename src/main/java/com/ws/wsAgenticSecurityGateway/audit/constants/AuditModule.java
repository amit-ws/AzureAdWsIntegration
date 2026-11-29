package com.ws.wsAgenticSecurityGateway.audit.constants;

public enum AuditModule {
    MCP_INBOUND,

    MCP_OUTBOUND,

    CAPABILITY_REGISTRY,

    ORCHESTRATION_LAYER,

    STS,

    PDP,

    SERVER_CONFIG,

    AGENT_REGISTRY,

    CAPABILITY_PROFILES,

    AUTH_CONFIG,

    SYSTEM,

    /** Intent-authZ MVP: task-aware authorization (holds). */
    INTENT
}
