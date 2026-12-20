package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import org.springframework.jdbc.core.JdbcTemplate;

import java.math.BigDecimal;
import java.sql.Array;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Types;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/**
 * Decision and approval records as they are stored, in one canonical form, for the chain of records (engine plan,
 * build order step 57). A record's fingerprint is taken from the row read back from the database, never from what the
 * gateway meant to write, so the check later reads exactly what the chain was made from: the database's own precision
 * for times, its own form for JSON.
 *
 * <p>The canonical form is the row's columns that hold a value, by column name, each value typed into plain text
 * (times to the microsecond, UTC for times with a zone; numbers as written; JSON parsed, so its keys are sorted too;
 * binary in base64url), written as the gateway's canonical JSON. A column the gateway adds later is empty on older
 * rows, so it leaves their fingerprints as they were.
 */
public final class StoredRows {

    /** The tables whose records are chained. */
    public enum Table {
        /** The decision ledger: one row per authorization decision. */
        LEDGER("pdp_audit_log"),
        /** The audit timeline: the decision's row and the intent records (holds, answers, runs, stops, settings). */
        TIMELINE("gateway_audit_log");

        private final String table;

        Table(String table) {
            this.table = table;
        }

        /** The table's name in the gateway's schema. */
        public String tableName() {
            return table;
        }
    }

    /** One stored record: its columns that hold a value, by name, typed into plain values. */
    public record Row(UUID id, Map<String, Object> columns) {

        /** The record's fingerprint: unpadded base64url SHA-256 of its canonical form. */
        public String hash() {
            return CanonicalJson.s256(CanonicalJson.bytes(columns));
        }

        /** A column's value as text, or null. */
        public String text(String column) {
            Object v = columns.get(column);
            return v == null ? null : v instanceof String s ? s
                    : new String(CanonicalJson.bytes(v), java.nio.charset.StandardCharsets.UTF_8);
        }
    }

    static final DateTimeFormatter MICROS = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSSSS", Locale.ROOT);
    private static final ObjectMapper JSON = new ObjectMapper();
    /** How many ids one read asks for at a time. */
    static final int BATCH = 500;

    private StoredRows() {
    }

    /** The stored rows of one table with these ids, by id; an id with no row is left out. */
    public static Map<UUID, Row> read(JdbcTemplate jdbc, Table table, Collection<UUID> ids) {
        Map<UUID, Row> out = new HashMap<>();
        List<UUID> all = new ArrayList<>(ids);
        for (int from = 0; from < all.size(); from += BATCH) {
            List<UUID> part = all.subList(from, Math.min(all.size(), from + BATCH));
            jdbc.query("select * from ws_agentic_security." + table.tableName() + " where id = any(?)",
                    ps -> ps.setArray(1, ps.getConnection().createArrayOf("uuid", part.toArray())),
                    rs -> {
                        Row row = row(rs);
                        out.put(row.id(), row);
                    });
        }
        return out;
    }

    /** The current row of the result set, in canonical form. */
    static Row row(ResultSet rs) throws SQLException {
        ResultSetMetaData md = rs.getMetaData();
        Map<String, Object> columns = new TreeMap<>();
        UUID id = null;
        for (int i = 1; i <= md.getColumnCount(); i++) {
            String name = md.getColumnLabel(i).toLowerCase(Locale.ROOT);
            Object value = value(rs, i, md.getColumnType(i), md.getColumnTypeName(i));
            if (value != null) {
                columns.put(name, value);
            }
            if ("id".equals(name) && value != null) {
                id = UUID.fromString(value.toString());
            }
        }
        if (id == null) {
            throw new SQLException("A chained record has no id");
        }
        return new Row(id, columns);
    }

    /** One column's value in plain form, or null when it holds none. */
    static Object value(ResultSet rs, int i, int type, String typeName) throws SQLException {
        switch (type) {
            case Types.TIMESTAMP -> {
                LocalDateTime t = rs.getObject(i, LocalDateTime.class);
                return t == null ? null : MICROS.format(t);
            }
            case Types.TIMESTAMP_WITH_TIMEZONE -> {
                OffsetDateTime t = rs.getObject(i, OffsetDateTime.class);
                return t == null ? null : MICROS.format(t.withOffsetSameInstant(ZoneOffset.UTC).toLocalDateTime()) + "Z";
            }
            case Types.DATE -> {
                LocalDate d = rs.getObject(i, LocalDate.class);
                return d == null ? null : d.toString();
            }
            case Types.TIME -> {
                LocalTime t = rs.getObject(i, LocalTime.class);
                return t == null ? null : t.toString();
            }
            case Types.BOOLEAN, Types.BIT -> {
                boolean b = rs.getBoolean(i);
                return rs.wasNull() ? null : Boolean.toString(b);
            }
            case Types.TINYINT, Types.SMALLINT, Types.INTEGER, Types.BIGINT -> {
                long v = rs.getLong(i);
                return rs.wasNull() ? null : Long.toString(v);
            }
            case Types.NUMERIC, Types.DECIMAL -> {
                BigDecimal v = rs.getBigDecimal(i);
                return v == null ? null : v.toPlainString();
            }
            case Types.REAL, Types.FLOAT, Types.DOUBLE -> {
                double v = rs.getDouble(i);
                return rs.wasNull() ? null : Double.toString(v);
            }
            case Types.BINARY, Types.VARBINARY, Types.LONGVARBINARY -> {
                byte[] b = rs.getBytes(i);
                return b == null ? null : Base64.getUrlEncoder().withoutPadding().encodeToString(b);
            }
            case Types.ARRAY -> {
                Array a = rs.getArray(i);
                if (a == null) {
                    return null;
                }
                List<String> items = new ArrayList<>();
                for (Object item : (Object[]) a.getArray()) {
                    items.add(item == null ? null : item.toString());
                }
                return items;
            }
            default -> {
                String s = rs.getString(i);
                if (s == null) {
                    return null;
                }
                if ("json".equalsIgnoreCase(typeName) || "jsonb".equalsIgnoreCase(typeName)) {
                    try {
                        Object parsed = JSON.readValue(s, Object.class);
                        return parsed == null ? "null" : parsed;
                    } catch (Exception notJson) {
                        return s;
                    }
                }
                return s;
            }
        }
    }
}
