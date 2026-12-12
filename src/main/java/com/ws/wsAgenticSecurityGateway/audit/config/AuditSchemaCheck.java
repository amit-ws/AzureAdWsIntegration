package com.ws.wsAgenticSecurityGateway.audit.config;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import jakarta.annotation.PostConstruct;
import jakarta.persistence.EntityManagerFactory;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Keeps the audit tables able to record every kind of event. When Hibernate first creates an audit table it adds a
 * check that lists the event kinds, statuses, severities and modules known at that time, and it never updates that
 * check afterwards. A new kind would then fail to save, and the record would be lost. At startup, after Hibernate's
 * schema update, any such check that is missing a current value is removed; the application itself only writes known
 * values. If a check can't be removed, the gateway doesn't start, because it couldn't keep a complete record.
 */
@Component
@Slf4j
public class AuditSchemaCheck {

    static final String SCHEMA = "ws_agentic_security";
    static final List<String> TABLES = List.of("gateway_audit_log", "pdp_audit_log");

    /** The columns that hold one of a fixed set of names, with the names each may hold today. */
    static final Map<String, Set<String>> COLUMNS = Map.of(
            "event_type", names(AuditEventType.values()),
            "status", names(AuditStatus.values()),
            "severity", names(AuditSeverity.values()),
            "module", names(AuditModule.values()));

    private static final Pattern COLUMN = Pattern.compile("\\b(event_type|status|severity|module)\\b");
    private static final Pattern LITERAL = Pattern.compile("'([^']*)'");
    private static final Pattern NAME = Pattern.compile("[A-Z][A-Z0-9_]*");

    private final JdbcTemplate jdbc;

    /**
     * @param emf asked for only so this runs after Hibernate's schema update, which may create the tables and checks
     */
    public AuditSchemaCheck(JdbcTemplate jdbc, EntityManagerFactory emf) {
        this.jdbc = jdbc;
    }

    @PostConstruct
    void removeOutOfDateChecks() {
        if (!onPostgres()) {
            log.info("Audit tables: not on PostgreSQL, so their checks aren't looked at");
            return;
        }
        for (String table : TABLES) {
            List<Map<String, Object>> checks = jdbc.queryForList("select con.conname as name, "
                    + "pg_get_constraintdef(con.oid) as def from pg_constraint con "
                    + "join pg_class c on c.oid = con.conrelid join pg_namespace n on n.oid = c.relnamespace "
                    + "where n.nspname = ? and c.relname = ? and con.contype = 'c'", SCHEMA, table);
            for (Map<String, Object> check : checks) {
                String name = String.valueOf(check.get("name"));
                String column = outOfDate(String.valueOf(check.get("def")));
                if (column == null) {
                    continue;
                }
                try {
                    jdbc.execute("alter table " + SCHEMA + "." + table + " drop constraint " + quoted(name));
                } catch (DataAccessException e) {
                    throw new IllegalStateException("The audit table " + table + " has an out-of-date check on "
                            + column + " (" + name + ") that couldn't be removed, so some records couldn't be saved",
                            e);
                }
                log.warn("Removed an out-of-date check on {}; new event kinds can now be recorded ({} on {})", table,
                        name, column);
            }
        }
    }

    /**
     * The column a check is on when it lists the names that column may hold and is missing at least one of today's,
     * else null. Any other check (on another column, or not a list of names) is left alone.
     */
    static String outOfDate(String definition) {
        if (definition == null || !definition.contains("ANY") || !definition.contains("ARRAY[")) {
            return null;
        }
        Set<String> columns = new LinkedHashSet<>();
        Matcher c = COLUMN.matcher(definition);
        while (c.find()) {
            columns.add(c.group(1));
        }
        if (columns.size() != 1) {
            return null;
        }
        String column = columns.iterator().next();
        Set<String> listed = new LinkedHashSet<>();
        Matcher l = LITERAL.matcher(definition);
        while (l.find()) {
            if (!NAME.matcher(l.group(1)).matches()) {
                return null; // not a list of names
            }
            listed.add(l.group(1));
        }
        if (listed.isEmpty()) {
            return null;
        }
        return listed.containsAll(COLUMNS.get(column)) ? null : column;
    }

    private boolean onPostgres() {
        String product = jdbc.execute((ConnectionCallback<String>) con -> con.getMetaData().getDatabaseProductName());
        return product != null && product.toLowerCase(Locale.ROOT).contains("postgres");
    }

    private static String quoted(String identifier) {
        return "\"" + identifier.replace("\"", "\"\"") + "\"";
    }

    private static Set<String> names(Enum<?>[] values) {
        return Arrays.stream(values).map(Enum::name).collect(Collectors.toUnmodifiableSet());
    }
}
