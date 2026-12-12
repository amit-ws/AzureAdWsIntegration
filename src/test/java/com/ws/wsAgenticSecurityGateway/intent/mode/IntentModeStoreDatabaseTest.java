package com.ws.wsAgenticSecurityGateway.intent.mode;

import com.ws.ThrowawayDatabaseTest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.lang.reflect.Method;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The intent state tables on a real, freshly created database (M0b, step 8): the gateway creates both with their keys
 * (or doesn't start); each version appears once per tenant; history can only be added to; the latest entry per tenant
 * and the history pages come back right; a direct edit of the stored row is found on the next refresh.
 */
@ThrowawayDatabaseTest
class IntentModeStoreDatabaseTest {

    @Autowired
    private IntentModeRepository modes;

    @Autowired
    private IntentModeChangeRepository history;

    @Autowired
    private IntentModeService service;

    @Autowired
    private JdbcTemplate jdbc;

    private final String tenant = "throwaway-mode-" + UUID.randomUUID();
    private final LocalDateTime t0 = LocalDateTime.of(2026, 12, 13, 0, 0).truncatedTo(ChronoUnit.SECONDS);

    private IntentModeChangeEntity change(String forTenant, String to, long version) {
        return IntentModeChangeEntity.builder().id(UUID.randomUUID()).wsTenantName(forTenant)
                .kind(version == 0 ? "SEED" : "ADMIN").fromMode(version == 0 ? null : "OFF").toMode(to)
                .toVersion(version).changedAt(t0.plusMinutes(version)).changedBy("sub-admin")
                .changedByName("gw-admin").reason("change " + version).requestId("req-" + version).build();
    }

    private void storedRow(String forTenant, String mode, long version) {
        modes.save(IntentModeEntity.builder().wsTenantName(forTenant).mode(mode).version(version)
                .updatedAt(t0.plusMinutes(version)).updatedBy("sub-admin").reason("change " + version).build());
    }

    @Test
    @DisplayName("fresh install: both tables have their keys and the history's index, so the gateway started")
    void freshInstall() {
        assertThat(modes.countModeKeys()).isEqualTo(2L);
        assertThat(jdbc.queryForObject("select count(*) from pg_indexes where schemaname = 'ws_agentic_security' "
                + "and indexname = 'idx_intent_mode_change_tenant_time'", Long.class)).isEqualTo(1L);
    }

    @Test
    @DisplayName("each version appears once per tenant; another tenant may use the same version")
    void oneEntryPerVersion() {
        history.save(change(tenant, "ON", 1));
        assertThatThrownBy(() -> history.save(change(tenant, "OFF", 1)))
                .isInstanceOf(DataIntegrityViolationException.class);
        history.save(change(tenant + "-other", "OFF", 1));
    }

    @Test
    @DisplayName("history can only be added to: no change or removal through code, and an entry can't be overwritten")
    void historyOnlyAdds() {
        List<String> methods = Arrays.stream(IntentModeChangeRepository.class.getMethods()).map(Method::getName)
                .toList();
        assertThat(methods).noneMatch(m -> m.startsWith("delete") || m.startsWith("update") || m.startsWith("saveAll"));

        IntentModeChangeEntity first = history.save(change(tenant, "ON", 1));
        IntentModeChangeEntity rewrite = IntentModeChangeEntity.builder().id(first.getId()).wsTenantName(tenant)
                .kind("ADMIN").fromMode("ON").toMode("OFF").toVersion(9L).changedAt(t0).changedBy("someone")
                .reason("rewrite").build();
        assertThatThrownBy(() -> history.save(rewrite)).isInstanceOf(DataIntegrityViolationException.class);
        assertThat(jdbc.queryForObject("select to_mode from ws_agentic_security.intent_mode_change where id = ?",
                String.class, first.getId())).isEqualTo("ON");
    }

    @Test
    @DisplayName("the latest entry per tenant is its highest version")
    void latestPerTenant() {
        history.save(change(tenant, "ON", 1));
        history.save(change(tenant, "WATCH", 3));
        history.save(change(tenant, "OFF", 2));
        history.save(change(tenant + "-b", "OFF", 7));
        List<IntentModeChangeEntity> latest = history.findLatestPerTenant().stream()
                .filter(c -> c.getWsTenantName().startsWith(tenant)).toList();
        assertThat(latest).extracting(c -> c.getWsTenantName() + "=" + c.getToMode() + "@" + c.getToVersion())
                .containsExactlyInAnyOrder(tenant + "=WATCH@3", tenant + "-b=OFF@7");
    }

    @Test
    @DisplayName("history pages come newest first, continue from an entry, and stay inside the tenant")
    void pages() {
        for (long v = 1; v <= 5; v++) {
            history.save(change(tenant, v % 2 == 0 ? "OFF" : "ON", v));
        }
        IntentModeChangeEntity elsewhere = history.save(change(tenant + "-other", "ON", 1));

        List<IntentModeService.HistoryEntry> page1 = service.history(tenant, 2, null);
        assertThat(page1).extracting(IntentModeService.HistoryEntry::version).containsExactly(5L, 4L);
        List<IntentModeService.HistoryEntry> page2 = service.history(tenant, 2, page1.get(1).id());
        assertThat(page2).extracting(IntentModeService.HistoryEntry::version).containsExactly(3L, 2L);
        List<IntentModeService.HistoryEntry> page3 = service.history(tenant, 2, page2.get(1).id());
        assertThat(page3).extracting(IntentModeService.HistoryEntry::version).containsExactly(1L);
        assertThat(page3.get(0).changedBy()).isEqualTo("gw-admin");
        assertThat(service.history(tenant, 2, elsewhere.getId())).isEmpty();
    }

    @Test
    @DisplayName("a direct edit of the stored row is found on the next refresh; the history keeps deciding")
    void directEditFound() {
        history.save(change(tenant, "ON", 1));
        storedRow(tenant, "ON", 1);
        service.refresh();
        assertThat(service.modeFor(tenant)).isEqualTo(new StepMode(tenant, IntentMode.ON, 1L, StepMode.Source.STORED));
        assertThat(service.current(tenant).flags()).isEmpty();

        jdbc.update("update ws_agentic_security.intent_mode set mode = 'OFF', version = 2 where ws_tenant_name = ?",
                tenant);
        service.refresh();
        assertThat(service.modeFor(tenant)).isEqualTo(new StepMode(tenant, IntentMode.ON, 1L, StepMode.Source.STORED));
        assertThat(service.current(tenant).flags()).contains(ModeView.FLAG_OUTSIDE_CHANGE);
    }
}
