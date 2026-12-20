package com.ws.wsAgenticSecurityGateway.audit.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * What Check records says about a record (engine plan, build order step 57): plain words for what it is, and every
 * time in UTC. Audit records keep their times in the gateway's own zone, so a gateway in India and one in a UTC cloud
 * name the same moment the same way, as the chain's own times and request times already are.
 */
class RecordWordsTest {

    private static final ZoneId INDIA = ZoneId.of("Asia/Kolkata");

    @Test
    @DisplayName("a record's own time, written in the gateway's zone, is said and given in UTC")
    void recordTimesInUtc() {
        assertThat(RecordWords.from("2026-12-20T22:55:40.052921", INDIA)).isEqualTo(" from 2026-12-20 17:25:40 UTC");
        assertThat(RecordWords.instantOf("2026-12-20T22:55:40.052921", INDIA)).isEqualTo("2026-12-20T17:25:40.052921Z");
        assertThat(RecordWords.from("2026-12-20T17:25:40.052921", ZoneOffset.UTC))
                .isEqualTo(" from 2026-12-20 17:25:40 UTC");
        // Past midnight in India is still the day before in UTC.
        assertThat(RecordWords.from("2026-12-21T01:10:00.000000", INDIA)).isEqualTo(" from 2026-12-20 19:40:00 UTC");
    }

    @Test
    @DisplayName("a time the gateway keeps in UTC stays as it is")
    void utcTimesKept() {
        assertThat(RecordWords.atUtc("2026-12-19T17:50:37.000001")).isEqualTo("at 2026-12-19 17:50:37 UTC");
        assertThat(RecordWords.instantOf("2026-12-19T17:50:37.000001", ZoneOffset.UTC))
                .isEqualTo("2026-12-19T17:50:37.000001Z");
    }

    @Test
    @DisplayName("a record with no time, or a time changed into something else, says nothing about when")
    void noTime() {
        for (String t : new String[] {null, "", "  ", "yesterday", "2026-12-20 22:55:40"}) {
            assertThat(RecordWords.from(t, INDIA)).isEmpty();
            assertThat(RecordWords.instantOf(t, INDIA)).isNull();
            assertThat(RecordWords.atUtc(t)).isEqualTo("at an unknown time");
        }
    }

    @Test
    @DisplayName("what a record is, in plain words, never its table or kind")
    void what() {
        assertThat(RecordWords.what(StoredRows.Table.LEDGER, "anything")).isEqualTo("A decision");
        assertThat(RecordWords.what(StoredRows.Table.TIMELINE, "PDP_DECISION_RENDERED"))
                .isEqualTo("A decision's Audit Log entry");
        assertThat(RecordWords.what(StoredRows.Table.TIMELINE, "INTENT_HOLD_ANSWERED")).isEqualTo("An approval answer");
        assertThat(RecordWords.what(StoredRows.Table.TIMELINE, "INTENT_RECORDS_CHECKED")).isEqualTo("A records check");
        assertThat(RecordWords.what(StoredRows.Table.TIMELINE, "SOMETHING_NEW")).isEqualTo("A record");
        assertThat(RecordWords.what(StoredRows.Table.TIMELINE, null)).isEqualTo("A record");
    }
}
