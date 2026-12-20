package com.ws.wsAgenticSecurityGateway.intent.door;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.authConfig.entity.GatewayAuthConfigEntity;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunRepository;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 44, the doors, on a real PostgreSQL started from an empty database: both keys exist; the default
 * door accepts today's console sign-in before anything is stored; an admin's first change stores the default door
 * (version 0) and then the change (version 1) in one transaction; Watch only on one door leaves another door on its
 * own On; two admins changing one door at once can't both win; a door is removed and brought back with its history
 * kept; a stored door changed outside the gateway is flagged; the run queries the Doors list and My requests use
 * read only the tenant's rows; and the step's door has its column on both audit tables.
 */
@ThrowawayDatabaseTest
class IntentDoorDatabaseTest {

    private static final String DIRECT = "mcp-client-stateful";

    @Autowired
    private DoorRegistry doors;
    @Autowired
    private IntentDoorRepository rows;
    @Autowired
    private IntentModeService modes;
    @Autowired
    private IntentRunRepository runs;
    @Autowired
    private GatewayAuthConfigRepository authConfigs;
    @Autowired
    private IssuerTenants issuerTenants;
    @Autowired
    private JdbcTemplate jdbc;

    private final String tenant = "doors-" + UUID.randomUUID().toString().substring(0, 8);
    private final List<UUID> linked = new ArrayList<>();
    private String console;

    @BeforeEach
    void link() {
        String issuer = "https://login.example.com/realms/" + tenant;
        linked.add(authConfigs.save(GatewayAuthConfigEntity.builder().wsTenantName(tenant).authMode("oauth2")
                .issuerUri(issuer).jwksUri(issuer + "/certs").enabled(true).build()).getId());
        issuerTenants.invalidate();
        assertThat(issuerTenants.linkedTenants()).contains(tenant);
        console = doors.defaultClient();
        assertThat(console).isNotBlank();
    }

    @AfterEach
    void unlink() {
        linked.forEach(authConfigs::deleteById);
        issuerTenants.invalidate();
    }

    private static DoorRegistry.Edit setting(String setting, String reason) {
        return new DoorRegistry.Edit(null, null, null, null, setting, reason);
    }

    private DoorRegistry.Door saved(DoorRegistry.Result r) {
        assertThat(r).as(String.valueOf(r)).isInstanceOf(DoorRegistry.Saved.class);
        return ((DoorRegistry.Saved) r).door();
    }

    private DoorRegistry.Door addDirect(String setting) {
        return saved(doors.add(tenant, new DoorRegistry.Edit(DIRECT, "Direct tool calls", false, console, setting,
                "Direct calls from the command line"), "sub-1", "gw-admin", "req-add"));
    }

    private Map<String, Object> row(String client) {
        return jdbc.queryForMap("SELECT display_name, takes_words, approvals_channel, setting, status, version, "
                + "updated_by, reason FROM ws_agentic_security.intent_door WHERE ws_tenant_name = ? AND client_id = ?",
                tenant, client);
    }

    private long count(String sql, Object... args) {
        Long n = jdbc.queryForObject(sql, Long.class, args);
        return n == null ? 0 : n;
    }

    @Test
    @DisplayName("fresh database: both keys exist, and the default door accepts today's console sign-in before anything "
            + "is stored")
    void defaultDoorBeforeAnyChange() {
        assertThat(rows.countDoorKeys()).isEqualTo(2L);
        DoorRegistry.Door door = doors.door(tenant, console).orElseThrow();
        assertThat(door.stored()).isFalse();
        assertThat(door.version()).isZero();
        assertThat(door.takesWords()).isTrue();
        assertThat(door.approvalsChannel()).isEqualTo(console);
        assertThat(door.setting()).isEqualTo(DoorSetting.FOLLOW);
        assertThat(doors.takesWords(tenant, console)).isTrue();
        assertThat(doors.takesWords(tenant, DIRECT)).isFalse();
        assertThat(doors.shownAt(tenant, console)).containsExactly(console);
        assertThat(count("SELECT count(*) FROM ws_agentic_security.intent_door WHERE ws_tenant_name = ?", tenant))
                .as("nothing stored by reading").isZero();
    }

    @Test
    @DisplayName("an admin's first change stores the default door (version 0, by the system) and then the change "
            + "(version 1, by the admin) in one transaction; the history reads newest first, in pages")
    void firstChangeStoresDefault() {
        DoorRegistry.Door door = doors.door(tenant, console).orElseThrow();
        DoorRegistry.Door watch = saved(doors.change(tenant, door.id(), 0L, setting("watch",
                "Trying intent on the console first"), "sub-1", "gw-admin", "req-1"));
        assertThat(watch.version()).isEqualTo(1L);
        assertThat(watch.setting()).isEqualTo(DoorSetting.WATCH);
        assertThat(watch.stored()).isTrue();
        assertThat(row(console)).containsEntry("setting", "WATCH").containsEntry("version", 1L)
                .containsEntry("status", "ACTIVE").containsEntry("updated_by", "sub-1")
                .containsEntry("takes_words", true).containsEntry("approvals_channel", console)
                .containsEntry("reason", "Trying intent on the console first");

        List<DoorRegistry.HistoryEntry> history = doors.history(tenant, door.id(), 20, null);
        assertThat(history).extracting(DoorRegistry.HistoryEntry::kind).containsExactly("CHANGED", "SEED");
        assertThat(history).extracting(DoorRegistry.HistoryEntry::version).containsExactly(1L, 0L);
        assertThat(history).extracting(DoorRegistry.HistoryEntry::changedBy).containsExactly("gw-admin", "system");
        assertThat(history.get(0).from()).isEqualTo("follow");
        assertThat(history.get(0).setting()).isEqualTo("watch");
        assertThat(history.get(0).changes()).containsExactly("setting");

        List<DoorRegistry.HistoryEntry> first = doors.history(tenant, door.id(), 1, null);
        assertThat(first).extracting(DoorRegistry.HistoryEntry::version).containsExactly(1L);
        assertThat(doors.history(tenant, door.id(), 1, first.get(0).id()))
                .extracting(DoorRegistry.HistoryEntry::version).containsExactly(0L);
        assertThat(doors.history("other." + tenant, door.id(), 20, null)).as("another tenant's door").isEmpty();

        doors.refresh();
        assertThat(doors.changedOutside(door.id())).isFalse();
        assertThat(doors.door(tenant, console).orElseThrow().version()).isEqualTo(1L);
    }

    @Test
    @DisplayName("Watch only on one door leaves another door on its own On, and a door that follows keeps the "
            + "tenant's state")
    void watchOnOneDoorLeavesAnotherOn() {
        DoorRegistry.Door direct = addDirect("on");
        assertThat(direct.version()).isEqualTo(1L);
        assertThat(row(DIRECT)).containsEntry("setting", "ON").containsEntry("takes_words", false)
                .containsEntry("approvals_channel", console).containsEntry("display_name", "Direct tool calls");
        DoorRegistry.Door door = doors.door(tenant, console).orElseThrow();
        assertThat(count("SELECT count(*) FROM ws_agentic_security.intent_door_change WHERE ws_tenant_name = ? "
                + "AND kind = 'SEED'", tenant)).as("adding a door stores the default one too").isEqualTo(1L);
        saved(doors.change(tenant, door.id(), 0L, setting("watch", "Trying intent on the console first"),
                "sub-1", "gw-admin", "req-2"));

        StepMode atConsole = modes.modeFor(tenant, console);
        assertThat(atConsole.mode().name()).isEqualTo("WATCH");
        assertThat(atConsole.source()).isEqualTo(StepMode.Source.DOOR);
        assertThat(atConsole.door()).isEqualTo(console);
        StepMode atDirect = modes.modeFor(tenant, DIRECT);
        assertThat(atDirect.mode().name()).isEqualTo("ON");
        assertThat(atDirect.source()).isEqualTo(StepMode.Source.DOOR);

        DoorRegistry.Door back = saved(doors.change(tenant, door.id(), 1L, setting("follow",
                "Console back to the tenant's state"), "sub-1", "gw-admin", "req-3"));
        assertThat(back.version()).isEqualTo(2L);
        StepMode follows = modes.modeFor(tenant, console);
        assertThat(follows.mode()).isEqualTo(modes.modeFor(tenant).mode());
        assertThat(follows.source()).isNotEqualTo(StepMode.Source.DOOR);
        assertThat(follows.door()).isEqualTo(console);
        assertThat(modes.modeFor(tenant, DIRECT).mode().name()).as("the other door is untouched").isEqualTo("ON");
    }

    @Test
    @DisplayName("two admins changing one door from the same version at once: one is saved, the other is told it "
            + "changed; a stale version changes nothing")
    void oneOfTwoAtOnce() throws Exception {
        DoorRegistry.Door direct = addDirect("follow");
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            CountDownLatch go = new CountDownLatch(1);
            List<Future<DoorRegistry.Result>> results = new ArrayList<>();
            for (String to : new String[]{"watch", "off"}) {
                results.add(pool.submit(() -> {
                    go.await();
                    return doors.change(tenant, direct.id(), 1L, setting(to, "Changing the direct door to " + to),
                            "sub-" + to, "admin-" + to, "req-" + to);
                }));
            }
            go.countDown();
            List<DoorRegistry.Result> both = new ArrayList<>();
            for (Future<DoorRegistry.Result> f : results) {
                both.add(f.get(20, TimeUnit.SECONDS));
            }
            assertThat(both).filteredOn(r -> r instanceof DoorRegistry.Saved).hasSize(1);
            assertThat(both).filteredOn(r -> r instanceof DoorRegistry.Conflict).hasSize(1);
        } finally {
            pool.shutdownNow();
        }
        assertThat(row(DIRECT)).containsEntry("version", 2L);
        assertThat(count("SELECT count(*) FROM ws_agentic_security.intent_door_change WHERE door_id = ?",
                direct.id())).isEqualTo(2L);

        DoorRegistry.Result stale = doors.change(tenant, direct.id(), 1L, setting("on", "A change from an old page"),
                "sub-1", "gw-admin", "req-stale");
        assertThat(stale).isInstanceOf(DoorRegistry.Conflict.class);
        assertThat(((DoorRegistry.Conflict) stale).current().version()).isEqualTo(2L);
        assertThat(row(DIRECT)).containsEntry("version", 2L);
    }

    @Test
    @DisplayName("a door is removed and brought back, its history kept; the same app can't be a door twice; the "
            + "default door and a channel in use can't be removed")
    void removeAndBringBack() {
        DoorRegistry.Door direct = addDirect("on");
        assertThat(doors.add(tenant, new DoorRegistry.Edit(DIRECT, "Again", false, console, "on",
                "The same app a second time"), "sub-1", "gw-admin", null))
                .isEqualTo(new DoorRegistry.Refused(DoorRegistry.EXISTS));
        DoorRegistry.Door door = doors.door(tenant, console).orElseThrow();
        DoorRegistry.Result keep = doors.remove(tenant, door.id(), 0L, "Removing the default door", "sub-1",
                "gw-admin", null);
        assertThat(keep).isEqualTo(new DoorRegistry.Refused(DoorRegistry.DEFAULT_REMOVE));

        DoorRegistry.Door removed = saved(doors.remove(tenant, direct.id(), 1L, "Direct calls are retired",
                "sub-1", "gw-admin", "req-rm"));
        assertThat(removed.active()).isFalse();
        assertThat(removed.version()).isEqualTo(2L);
        assertThat(row(DIRECT)).containsEntry("status", "REMOVED");
        assertThat(doors.door(tenant, DIRECT)).isEmpty();
        assertThat(doors.removed(tenant)).extracting(DoorRegistry.Door::clientId).containsExactly(DIRECT);

        DoorRegistry.Door back = saved(doors.add(tenant, new DoorRegistry.Edit(DIRECT, "Direct tool calls", false,
                console, "watch", "Direct calls are back for a pilot"), "sub-1", "gw-admin", "req-back"));
        assertThat(back.id()).isEqualTo(direct.id());
        assertThat(back.version()).isEqualTo(3L);
        assertThat(back.setting()).isEqualTo(DoorSetting.WATCH);
        assertThat(doors.history(tenant, direct.id(), 20, null)).extracting(DoorRegistry.HistoryEntry::kind)
                .containsExactly("RESTORED", "REMOVED", "ADDED");

        assertThatThrownBy(() -> jdbc.update("INSERT INTO ws_agentic_security.intent_door (id, ws_tenant_name, "
                        + "client_id, display_name, takes_words, setting, status, version, updated_at, updated_by, "
                        + "reason) VALUES (?, ?, ?, 'Twice', false, 'ON', 'ACTIVE', 1, now(), 'x', 'a second row')",
                UUID.randomUUID(), tenant, DIRECT))
                .as("the key keeps one row per app per tenant").isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    @DisplayName("a stored door changed outside the gateway is flagged, and its history keeps deciding")
    void outsideChange() {
        DoorRegistry.Door direct = addDirect("on");
        doors.refresh();
        assertThat(doors.changedOutside(direct.id())).isFalse();
        jdbc.update("UPDATE ws_agentic_security.intent_door SET setting = 'OFF' WHERE id = ?", direct.id());
        doors.refresh();
        assertThat(doors.changedOutside(direct.id())).isTrue();
        assertThat(doors.door(tenant, DIRECT).orElseThrow().setting()).as("the history decides")
                .isEqualTo(DoorSetting.ON);
        assertThat(modes.modeFor(tenant, DIRECT).mode().name()).isEqualTo("ON");

        DoorRegistry.Door fixed = saved(doors.change(tenant, direct.id(), 1L, setting("watch",
                "Setting the direct door again"), "sub-1", "gw-admin", null));
        assertThat(row(DIRECT)).containsEntry("setting", "WATCH").containsEntry("version", fixed.version());
        doors.refresh();
        assertThat(doors.changedOutside(direct.id())).as("an admin's change puts them back in step").isFalse();
    }

    @Test
    @DisplayName("the run queries: the apps seen at the tenant in the last 30 days, busiest first; a person's runs "
            + "through the doors an app shows, and nobody else's")
    void runQueries() {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        String sub = "sub-" + UUID.randomUUID();
        run(tenant, sub, console, now.minus(Duration.ofMinutes(5)));
        run(tenant, sub, console, now.minus(Duration.ofMinutes(4)));
        run(tenant, sub, "support-portal", now.minus(Duration.ofMinutes(3)));
        run(tenant, "someone-else", "support-portal", now.minus(Duration.ofMinutes(2)));
        run(tenant, sub, "support-portal", now.minus(Duration.ofDays(31)));
        run("other." + tenant, sub, "elsewhere", now.minus(Duration.ofMinutes(1)));

        LocalDateTime from = LocalDateTime.ofInstant(now.minus(Duration.ofDays(30)), ZoneOffset.UTC);
        List<Object[]> seen = runs.countDoorsSince(tenant, from, 10);
        assertThat(seen).extracting(r -> r[0]).containsExactly(console, "support-portal");
        assertThat(seen).extracting(r -> ((Number) r[1]).longValue()).containsExactly(2L, 2L);
        assertThat(runs.countDoorsSince(tenant, from, 1)).hasSize(1);

        LocalDateTime to = LocalDateTime.ofInstant(now.plusSeconds(60), ZoneOffset.UTC);
        List<IntentRunEntity> mine = runs.findPersonPageAtDoors(tenant, sub, List.of(console, "support-portal"),
                from, to, to, new UUID(-1L, -1L), 10);
        assertThat(mine).extracting(IntentRunEntity::getFrontDoorAzp)
                .containsExactly("support-portal", console, console);
        assertThat(runs.findPersonPageAtDoors(tenant, sub, List.of(console), from, to, to, new UUID(-1L, -1L), 10))
                .hasSize(2).allMatch(r -> console.equals(r.getFrontDoorAzp()));
    }

    @Test
    @DisplayName("the step's door has its own column on both audit tables, as long as an app id")
    void auditColumns() {
        for (String table : new String[]{"gateway_audit_log", "pdp_audit_log"}) {
            Integer length = jdbc.queryForObject("SELECT character_maximum_length FROM information_schema.columns "
                    + "WHERE table_schema = 'ws_agentic_security' AND table_name = ? AND column_name = 'intent_door'",
                    Integer.class, table);
            assertThat(length).as(table).isEqualTo(128);
        }
    }

    private void run(String tenantName, String owner, String door, Instant at) {
        Timestamp t = Timestamp.valueOf(LocalDateTime.ofInstant(at, ZoneOffset.UTC));
        jdbc.update("INSERT INTO ws_agentic_security.intent_run (id, ws_tenant_name, origin, owner_sub, "
                        + "owner_username, front_door_azp, turn_id, started_at, last_activity_at, mode_at_start) "
                        + "VALUES (?, ?, 'CONSOLE', ?, 'person', ?, ?, ?, ?, 'ON')",
                UUID.randomUUID(), tenantName, owner, door, "turn-" + UUID.randomUUID(), t, t);
    }
}
