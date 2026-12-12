package com.ws.wsAgenticSecurityGateway.intent.run;

/**
 * What names a run that started at the gateway (M0b): the tenant, the caller's subject and client, and the console's
 * turn id (or, for a call that isn't a console turn, a key made from its trace). The same as a task's key for a
 * console turn, so a turn's run and its task can't disagree. Missing values are empty strings, never null, so the
 * unique key always applies.
 */
public record RunKey(String tenant, String sub, String azp, String turnId) {
}
