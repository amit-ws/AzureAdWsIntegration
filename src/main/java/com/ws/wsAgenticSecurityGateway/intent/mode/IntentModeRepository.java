package com.ws.wsAgenticSecurityGateway.intent.mode;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

/** The stored intent state, one row per tenant. */
public interface IntentModeRepository extends JpaRepository<IntentModeEntity, String> {

    /**
     * How many of the two keys the intent state tables rely on exist: the stored state's primary key and the history's
     * one-entry-per-version key. Checked at startup.
     */
    @Query(value = "select (select count(*) from pg_constraint where contype = 'p' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_mode')) "
            + "+ (select count(*) from pg_constraint where conname = 'uk_intent_mode_change_version' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_mode_change'))", nativeQuery = true)
    long countModeKeys();
}
