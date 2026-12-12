package com.ws.wsAgenticSecurityGateway.audit.config;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Which audit-table checks the startup check removes (M0b): only a list of names for one of the four named columns
 * that is missing a current value. When one can't be removed, the gateway doesn't start.
 */
class AuditSchemaCheckTest {

    /** A check as PostgreSQL prints it back. */
    private static String listed(String column, List<String> values) {
        return "CHECK (((" + column + ")::text = ANY ((ARRAY[" + values.stream()
                .map(v -> "'" + v + "'::character varying").collect(Collectors.joining(", "))
                + "])::text[])))";
    }

    private static List<String> all(Enum<?>[] values) {
        return Arrays.stream(values).map(Enum::name).toList();
    }

    @Test
    @DisplayName("a list missing a current value is out of date; a complete list, or one with extra old values, is not")
    void listsOfNames() {
        assertThat(AuditSchemaCheck.outOfDate(listed("status", List.of("SUCCESS", "FAILURE")))).isEqualTo("status");
        assertThat(AuditSchemaCheck.outOfDate(listed("status", all(AuditStatus.values())))).isNull();
        List<String> withRetired = new java.util.ArrayList<>(all(AuditStatus.values()));
        withRetired.add("RETIRED_STATUS");
        assertThat(AuditSchemaCheck.outOfDate(listed("status", withRetired))).isNull();
        List<String> types = new java.util.ArrayList<>(all(AuditEventType.values()));
        types.remove(AuditEventType.PDP_DECISION_RENDERED.name());
        assertThat(AuditSchemaCheck.outOfDate(listed("event_type", types))).isEqualTo("event_type");
        assertThat(AuditSchemaCheck.outOfDate("CHECK ((module)::text = ANY (ARRAY['PDP'::text]))"))
                .isEqualTo("module");
    }

    @Test
    @DisplayName("anything else is left alone: other columns, checks that aren't lists of names, two columns at once")
    void notLists() {
        assertThat(AuditSchemaCheck.outOfDate(listed("intent_mode", List.of("ON")))).isNull();
        assertThat(AuditSchemaCheck.outOfDate("CHECK ((duration_ms >= 0))")).isNull();
        assertThat(AuditSchemaCheck.outOfDate("CHECK (((status)::text <> ''::text))")).isNull();
        assertThat(AuditSchemaCheck.outOfDate(listed("status", List.of("lower case")))).isNull();
        assertThat(AuditSchemaCheck.outOfDate("CHECK (((status)::text = ANY (ARRAY['SUCCESS'::text])) AND "
                + "((severity)::text = ANY (ARRAY['INFO'::text])))")).isNull();
        assertThat(AuditSchemaCheck.outOfDate(null)).isNull();
        assertThat(AuditSchemaCheck.outOfDate("CHECK (((event_type_old)::text = ANY (ARRAY['X'::text])))")).isNull();
    }

    @Test
    @DisplayName("a check that can't be removed stops startup, naming the table and the check")
    void removalFails() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(jdbc.execute(any(ConnectionCallback.class))).thenReturn("PostgreSQL");
        when(jdbc.queryForList(anyString(), eq(AuditSchemaCheck.SCHEMA), eq("gateway_audit_log")))
                .thenReturn(List.of(Map.of("name", "gateway_audit_log_status_check",
                        "def", listed("status", List.of("SUCCESS")))));
        when(jdbc.queryForList(anyString(), eq(AuditSchemaCheck.SCHEMA), eq("pdp_audit_log"))).thenReturn(List.of());
        doThrow(new DataAccessResourceFailureException("permission denied")).when(jdbc).execute(anyString());

        AuditSchemaCheck check = new AuditSchemaCheck(jdbc, null);
        assertThatThrownBy(check::removeOutOfDateChecks).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("gateway_audit_log").hasMessageContaining("gateway_audit_log_status_check");
        verify(jdbc).execute("alter table ws_agentic_security.gateway_audit_log drop constraint "
                + "\"gateway_audit_log_status_check\"");
    }

    @Test
    @DisplayName("on a database that isn't PostgreSQL, nothing is looked at")
    void notPostgres() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(jdbc.execute(any(ConnectionCallback.class))).thenReturn("H2");
        new AuditSchemaCheck(jdbc, null).removeOutOfDateChecks();
        verify(jdbc).execute(any(ConnectionCallback.class));
        org.mockito.Mockito.verifyNoMoreInteractions(jdbc);
    }
}
