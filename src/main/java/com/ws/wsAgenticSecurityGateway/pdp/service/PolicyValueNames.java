package com.ws.wsAgenticSecurityGateway.pdp.service;

import java.util.Set;

/**
 * Names of values the gateway works out from the person's request and adds to a step, read in policies as
 * context.&lt;name&gt; (engine plan M1, item 7). The save check accepts them, and a test run, which has no request,
 * notes that a condition on them counts as false there. A source of such values declares its names here, so the policy
 * package needs no import of the code that works them out.
 */
public interface PolicyValueNames {

    /** The names, without the "context." prefix. */
    Set<String> names();
}
