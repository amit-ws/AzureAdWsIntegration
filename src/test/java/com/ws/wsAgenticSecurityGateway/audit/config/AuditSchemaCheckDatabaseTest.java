package com.ws.wsAgenticSecurityGateway.audit.config;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The audit tables on a real, freshly created database (M0b). The gateway starts on an empty database and creates the
 * new columns and run indexes. The checks Hibernate writes on a new table list every value, so they're kept. A check
 * left from an older version, which lists fewer values, refuses a new kind of record until the startup check removes
 * it, with a warning; any other check is left alone.
 */
@ThrowawayDatabaseTest
class AuditSchemaCheckDatabaseTest {

    private static final String SCHEMA = AuditSchemaCheck.SCHEMA;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private AuditSchemaCheck check;

    @Autowired
    private GatewayAuditLogRepository repository;

    private List<Map<String, Object>> checks(String table) {
        return jdbc.queryForList("select con.conname as name, pg_get_constraintdef(con.oid) as def "
                + "from pg_constraint con join pg_class c on c.oid = con.conrelid "
                + "join pg_namespace n on n.oid = c.relnamespace "
                + "where n.nspname = ? and c.relname = ? and con.contype = 'c'", SCHEMA, table);
    }

    private boolean hasCheck(String table, String name) {
        return checks(table).stream().anyMatch(c -> name.equals(c.get("name")));
    }

    private static GatewayAuditLog row(AuditStatus status) {
        return GatewayAuditLog.builder()
                .eventType(AuditEventType.PDP_DECISION_RENDERED)
                .module(AuditModule.PDP)
                .status(status)
                .severity(AuditSeverity.WARN)
                .wsTenantName("throwaway")
                .correlationId("schema-check-" + UUID.randomUUID())
                .timestamp(LocalDateTime.now())
                .intentMode("ON")
                .modeVersion(3L)
                .modeSource("STORED")
                .runId(UUID.randomUUID())
                .build();
    }

    @Test
    @DisplayName("fresh install: the new columns and run indexes exist on both tables, and Hibernate's own checks, "
            + "which list every value, are kept")
    void freshInstall() {
        for (String table : AuditSchemaCheck.TABLES) {
            List<String> columns = jdbc.queryForList("select column_name from information_schema.columns "
                    + "where table_schema = ? and table_name = ?", String.class, SCHEMA, table);
            assertThat(columns).as(table).contains("intent_mode", "mode_version", "mode_source", "run_id");
            assertThat(checks(table)).as(table + ": every check is complete")
                    .allSatisfy(c -> assertThat(AuditSchemaCheck.outOfDate(String.valueOf(c.get("def"))))
                            .as(String.valueOf(c.get("def"))).isNull());
        }
        assertThat(checks("gateway_audit_log")).as("Hibernate wrote its checks").isNotEmpty();
        List<String> indexes = jdbc.queryForList("select indexname from pg_indexes where schemaname = ?",
                String.class, SCHEMA);
        assertThat(indexes).contains("idx_gateway_audit_run", "idx_pdp_audit_run");

        GatewayAuditLog saved = repository.save(row(AuditStatus.SUCCESS));
        GatewayAuditLog read = repository.findById(saved.getId()).orElseThrow();
        assertThat(read.getIntentMode()).isEqualTo("ON");
        assertThat(read.getModeVersion()).isEqualTo(3L);
        assertThat(read.getModeSource()).isEqualTo("STORED");
        assertThat(read.getRunId()).isEqualTo(saved.getRunId());
        repository.deleteById(saved.getId());
    }

    @Test
    @DisplayName("a check from an older version refuses a new kind of record; the startup check removes it, with a "
            + "warning, and the record then saves")
    void outOfDateCheckRemoved() {
        String old = "gateway_audit_log_status_from_older_version";
        jdbc.execute("alter table " + SCHEMA + ".gateway_audit_log add constraint " + old
                + " check (status in ('SUCCESS', 'FAILURE'))");
        assertThatThrownBy(() -> repository.save(row(AuditStatus.DENIED)))
                .as("the old check bites").isInstanceOf(DataIntegrityViolationException.class);

        Logger logger = (Logger) LoggerFactory.getLogger(AuditSchemaCheck.class);
        ListAppender<ILoggingEvent> logs = new ListAppender<>();
        logs.start();
        logger.addAppender(logs);
        try {
            check.removeOutOfDateChecks();
        } finally {
            logger.detachAppender(logs);
        }
        assertThat(hasCheck("gateway_audit_log", old)).isFalse();
        assertThat(logs.list).singleElement().satisfies(e -> {
            assertThat(e.getLevel().toString()).isEqualTo("WARN");
            assertThat(e.getFormattedMessage()).startsWith("Removed an out-of-date check on gateway_audit_log; new "
                    + "event kinds can now be recorded").contains(old);
        });

        GatewayAuditLog saved = repository.save(row(AuditStatus.DENIED));
        assertThat(repository.findById(saved.getId())).isPresent();
        repository.deleteById(saved.getId());
    }

    @Test
    @DisplayName("any other check is left alone: one that isn't a list of names, or one that lists every value")
    void otherChecksKept() {
        String notNames = "gateway_audit_log_duration_not_negative";
        String full = "pdp_audit_log_severity_complete";
        jdbc.execute("alter table " + SCHEMA + ".gateway_audit_log add constraint " + notNames
                + " check (duration_ms is null or duration_ms >= 0)");
        String every = String.join(", ", java.util.Arrays.stream(AuditSeverity.values())
                .map(v -> "'" + v.name() + "'").toList());
        jdbc.execute("alter table " + SCHEMA + ".pdp_audit_log add constraint " + full + " check (severity in ("
                + every + "))");
        try {
            check.removeOutOfDateChecks();
            assertThat(hasCheck("gateway_audit_log", notNames)).isTrue();
            assertThat(hasCheck("pdp_audit_log", full)).isTrue();
        } finally {
            jdbc.execute("alter table " + SCHEMA + ".gateway_audit_log drop constraint if exists " + notNames);
            jdbc.execute("alter table " + SCHEMA + ".pdp_audit_log drop constraint if exists " + full);
        }
    }
}
