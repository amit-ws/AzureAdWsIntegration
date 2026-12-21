package com.ws.wsAgenticSecurityGateway.audit.service;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Locale;

/**
 * Chained records in plain words, for what Check records says (engine plan, build order step 57): what a record is,
 * and when it says it happened. Never a table, column or kind name.
 *
 * <p>Audit records keep their times without a zone, in the gateway's own time zone (Java's default zone, which the
 * database driver also gives the session). Check records gives every time in UTC, in its words and in its answer, as
 * it gives the chain's own times and when requests were made (NIST AU-8: time stamps that map to UTC).
 */
final class RecordWords {

    private static final DateTimeFormatter SHOWN = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.ROOT);

    private RecordWords() {
    }

    /** What a record is, from its table and kind. */
    static String what(StoredRows.Table table, String kind) {
        if (table == StoredRows.Table.LEDGER) {
            return "A decision";
        }
        String k = kind == null ? "" : kind;
        return switch (k) {
            case "PDP_DECISION_RENDERED" -> "A decision's Audit Log entry";
            case "INTENT_HOLD_CREATED" -> "A step held for approval";
            case "INTENT_HOLD_REUSED" -> "A held step asked again";
            case "INTENT_HOLD_REFUSED" -> "A step refused while held";
            case "INTENT_HOLD_EXPIRED" -> "An approval that ran out of time";
            case "INTENT_HOLD_ANSWERED" -> "An approval answer";
            case "INTENT_HOLD_ANSWER_REFUSED" -> "An approval answer that wasn't used";
            case "INTENT_HOLD_RUN" -> "An approved step's run";
            case "INTENT_HOLD_SERVED" -> "An approved step's result used to finish the answer";
            case "INTENT_HOLD_WITHDRAWN" -> "A withdrawn approval";
            case "INTENT_TASK_CREATED" -> "A new request";
            case "INTENT_TASK_STOPPED" -> "A request's stop";
            case "INTENT_SIDE_DOOR_REFUSED", "INTENT_SIDE_DOOR_WATCHED" -> "A call around the checks";
            case "INTENT_MODE_CHANGED", "INTENT_MODE_OUTSIDE_CHANGE" -> "A change to intent checks";
            case "INTENT_DOOR_CHANGED", "INTENT_DOOR_OUTSIDE_CHANGE" -> "A change to a front door's setting";
            case "INTENT_PACK_CHANGED", "INTENT_PACK_ITEMS_SUSPENDED", "INTENT_PACK_ITEMS_RESUMED" ->
                    "A change to a config pack";
            case "INTENT_RUN_REPORT_VIEWED" -> "A run report view";
            case "INTENT_RUN_REPORT_SAVED" -> "A run report save";
            case "INTENT_RUN_REPORT_CHECKED" -> "A run report file check";
            case "INTENT_RECORDS_CHECKED" -> "A records check";
            default -> "A record";
        };
    }

    /** " from <time> UTC" for a record's own time, or nothing when it has none. */
    static String from(String recordAt) {
        return from(recordAt, ZoneId.systemDefault());
    }

    /** " from <time> UTC" for a record's own time, written in the given zone, or nothing when it has none. */
    static String from(String recordAt, ZoneId written) {
        Instant t = instant(recordAt, written);
        return t == null ? "" : " from " + shown(t);
    }

    /** "at <time> UTC" for a time the gateway keeps in UTC, to the second. */
    static String atUtc(String utc) {
        Instant t = instant(utc, ZoneOffset.UTC);
        return t == null ? "at an unknown time" : "at " + shown(t);
    }

    /** A record's own time as an ISO 8601 instant in UTC, for the check's answer; null when it has none. */
    static String instantOf(String recordAt) {
        return instantOf(recordAt, ZoneId.systemDefault());
    }

    /** A time written in the given zone, as an ISO 8601 instant in UTC; null when there is none. */
    static String instantOf(String recordAt, ZoneId written) {
        Instant t = instant(recordAt, written);
        return t == null ? null : t.toString();
    }

    private static String shown(Instant t) {
        return SHOWN.format(t.atOffset(ZoneOffset.UTC)) + " UTC";
    }

    private static Instant instant(String at, ZoneId written) {
        if (at == null || at.isBlank()) {
            return null;
        }
        try {
            return LocalDateTime.parse(at, StoredRows.MICROS).atZone(written).toInstant();
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
