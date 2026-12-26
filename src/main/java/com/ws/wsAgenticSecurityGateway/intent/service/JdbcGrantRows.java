package com.ws.wsAgenticSecurityGateway.intent.service;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * The request chains of build order step 70, kept in the database. Read straight from the tables in one statement (one
 * moment: an answer committed between two reads can't make an intact chain look broken), never from copies of rows a
 * web request may still hold. Since build order step 114 a request's chain also keeps the person's answer to its plan.
 */
@Component
public class JdbcGrantRows implements GrantRows {

    private static final String SCHEMA = "ws_agentic_security";
    private static final String READ = "select t.grants_count, t.grants_head, t.grants_seal, h.id as hold_id, "
            + "h.add_key, h.status, h.grant_seq, h.grant_answer, h.grant_at, h.grant_link from " + SCHEMA
            + ".intent_task t left join " + SCHEMA + ".intent_hold h on h.task_id = t.id and h.kind in ('ADD', 'PLAN') "
            + "where t.id = ? order by h.created_at, h.id";

    private final JdbcTemplate jdbc;

    public JdbcGrantRows(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<Snapshot> read(UUID taskId) {
        return snapshot(taskId);
    }

    @Override
    public Optional<Snapshot> readLocked(UUID taskId) {
        List<UUID> locked = jdbc.query("select id from " + SCHEMA + ".intent_task where id = ? for update",
                (rs, n) -> rs.getObject("id", UUID.class), taskId);
        return locked.isEmpty() ? Optional.empty() : snapshot(taskId);
    }

    @Override
    public int writeLink(UUID holdId, int seq, String answer, LocalDateTime at, String link) {
        return jdbc.update("update " + SCHEMA + ".intent_hold set grant_seq = ?, grant_answer = ?, grant_at = ?, "
                + "grant_link = ? where id = ? and kind in ('ADD', 'PLAN') and grant_seq is null "
                + "and grant_answer is null "
                + "and grant_at is null and grant_link is null", seq, answer, at, link, holdId);
    }

    @Override
    public int moveEnd(UUID taskId, int from, int count, String last, String seal) {
        return jdbc.update("update " + SCHEMA + ".intent_task set grants_count = ?, grants_head = ?, grants_seal = ? "
                + "where id = ? and grants_count = ?", count, last, seal, taskId, from);
    }

    private Optional<Snapshot> snapshot(UUID taskId) {
        GrantChain.End[] end = {null};
        List<GrantChain.Row> rows = new ArrayList<>();
        jdbc.query(READ, rs -> {
            if (end[0] == null) {
                end[0] = new GrantChain.End((Integer) rs.getObject("grants_count", Integer.class),
                        rs.getString("grants_head"), rs.getString("grants_seal"));
            }
            UUID hold = rs.getObject("hold_id", UUID.class);
            if (hold != null) {
                rows.add(row(rs, hold));
            }
        }, taskId);
        return end[0] == null ? Optional.empty() : Optional.of(new Snapshot(end[0], List.copyOf(rows)));
    }

    private static GrantChain.Row row(ResultSet rs, UUID hold) throws SQLException {
        return new GrantChain.Row(hold, rs.getString("add_key"), rs.getString("status"),
                rs.getObject("grant_seq", Integer.class), rs.getString("grant_answer"),
                rs.getObject("grant_at", LocalDateTime.class), rs.getString("grant_link"));
    }
}
