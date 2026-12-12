package com.ws.wsAgenticSecurityGateway.intent.mode;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Each tenant's intent state (M0b, step 8): read from the database at startup and on refresh, never on a step; the
 * history's latest entry decides; an older read never wins; a failed read keeps the last states; a stored row that
 * disagrees with the history is flagged and recorded once; the strictest state covers steps with no tenant.
 */
class IntentModeServiceTest {

    private static final LocalDateTime T0 = LocalDateTime.of(2026, 12, 13, 0, 0);

    private IntentModeRepository modes;
    private IntentModeChangeRepository history;
    private IssuerTenants issuers;
    private GatewayAuditService audit;
    private final List<IntentModeChangeEntity> latest = new ArrayList<>();
    private final List<IntentModeEntity> stored = new ArrayList<>();

    @BeforeEach
    void setUp() {
        modes = mock(IntentModeRepository.class);
        history = mock(IntentModeChangeRepository.class);
        issuers = mock(IssuerTenants.class);
        audit = mock(GatewayAuditService.class);
        when(modes.countModeKeys()).thenReturn(2L);
        when(history.findLatestPerTenant()).thenAnswer(call -> List.copyOf(latest));
        when(modes.findAll()).thenAnswer(call -> List.copyOf(stored));
    }

    private IntentModeService service(String startingMode) {
        IntentProperties p = new IntentProperties();
        p.setStartingMode(startingMode);
        return new IntentModeService(p, modes, history, issuers, audit);
    }

    private IntentModeService started(String startingMode) {
        IntentModeService s = service(startingMode);
        s.afterSingletonsInstantiated();
        return s;
    }

    private static IntentModeChangeEntity change(String tenant, String to, long version, String by) {
        return IntentModeChangeEntity.builder().id(UUID.randomUUID()).wsTenantName(tenant)
                .kind(version == 0 ? "SEED" : "ADMIN").fromMode(version == 0 ? null : "OFF").toMode(to)
                .toVersion(version).changedAt(T0.plusMinutes(version)).changedBy("sub-" + by).changedByName(by)
                .reason("reason " + version).build();
    }

    private static IntentModeEntity row(String tenant, String mode, long version) {
        return IntentModeEntity.builder().wsTenantName(tenant).mode(mode).version(version)
                .updatedAt(T0.plusMinutes(version)).updatedBy("x").reason("r").build();
    }

    /** A tenant whose stored row and history agree. */
    private void stored(String tenant, String mode, long version) {
        latest.removeIf(c -> c.getWsTenantName().equals(tenant));
        stored.removeIf(r -> r.getWsTenantName().equals(tenant));
        latest.add(change(tenant, mode, version, "gw-admin"));
        stored.add(row(tenant, mode, version));
    }

    @Test
    @DisplayName("a tenant with nothing stored runs in the starting value at version 0")
    void startingValue() {
        IntentModeService s = started("watch");
        assertThat(s.modeFor("acme")).isEqualTo(new StepMode("acme", IntentMode.WATCH, 0L,
                StepMode.Source.STARTING_VALUE));
        ModeView view = s.current("acme");
        assertThat(view.state()).isEqualTo("watch");
        assertThat(view.stored()).isFalse();
        assertThat(view.flags()).containsExactly(ModeView.FLAG_STARTING_VALUE);
    }

    @Test
    @DisplayName("a stored tenant runs in its latest history entry; a step's lookup never touches the database")
    void storedAndMemoryOnly() {
        stored("acme", "OFF", 4);
        IntentModeService s = started("on");
        clearInvocations(modes, history);
        for (int i = 0; i < 1000; i++) {
            assertThat(s.modeFor("acme")).isEqualTo(new StepMode("acme", IntentMode.OFF, 4L, StepMode.Source.STORED));
            s.modeFor("other");
            s.modeFor(null);
        }
        verifyNoInteractions(modes, history);
        ModeView view = s.current("acme");
        assertThat(view).isEqualTo(new ModeView("acme", "off", 4L, T0.plusMinutes(4).toInstant(ZoneOffset.UTC),
                "gw-admin", "reason 4", true, List.of()));
    }

    @Test
    @DisplayName("a refresh moves to a newer version, and never back to an older one (a lagging read)")
    void neverOlder() {
        stored("acme", "ON", 3);
        IntentModeService s = started("on");
        stored("acme", "OFF", 2);
        s.refresh();
        assertThat(s.modeFor("acme").version()).isEqualTo(3L);
        assertThat(s.modeFor("acme").mode()).isEqualTo(IntentMode.ON);
        stored("acme", "WATCH", 4);
        s.refresh();
        assertThat(s.modeFor("acme")).isEqualTo(new StepMode("acme", IntentMode.WATCH, 4L, StepMode.Source.STORED));
    }

    @Test
    @DisplayName("a failed refresh keeps the last states, says so on the page, and recovers on the next good read")
    void staleIfError() {
        stored("acme", "WATCH", 2);
        IntentModeService s = started("on");
        when(history.findLatestPerTenant()).thenThrow(new IllegalStateException("db down"));
        s.refresh();
        s.refresh();
        assertThat(s.modeFor("acme").mode()).isEqualTo(IntentMode.WATCH);
        assertThat(s.current("acme").flags()).containsExactly(ModeView.FLAG_STALE);
        doAnswer(call -> List.copyOf(latest)).when(history).findLatestPerTenant();
        s.refresh();
        assertThat(s.current("acme").flags()).isEmpty();
    }

    @Test
    @DisplayName("startup stops when the settings can't be read, or when the tables lack their keys")
    void startupStops() {
        when(modes.countModeKeys()).thenThrow(new IllegalStateException("db down"));
        assertThatThrownBy(() -> started("on")).isInstanceOf(IllegalStateException.class)
                .hasMessage(IntentModeService.STARTUP_READ_FAILED);
        doReturn(1L).when(modes).countModeKeys();
        assertThatThrownBy(() -> started("on")).isInstanceOf(IllegalStateException.class)
                .hasMessageStartingWith(IntentModeService.KEYS_MISSING);
        doReturn(2L).when(modes).countModeKeys();
        when(history.findLatestPerTenant()).thenThrow(new IllegalStateException("db down"));
        assertThatThrownBy(() -> started("on")).hasMessage(IntentModeService.STARTUP_READ_FAILED);
    }

    @Test
    @DisplayName("a stored row changed outside the gateway: the history keeps deciding, the page flags it, and it's "
            + "recorded once per finding")
    void outsideChange() {
        stored("acme", "ON", 4);
        IntentModeService s = started("on");
        verify(audit, never()).auditIntentModeOutsideChange(anyString(), any(), anyLong(), any(), any());

        stored.removeIf(r -> r.getWsTenantName().equals("acme"));
        stored.add(row("acme", "OFF", 5)); // someone edited the table directly
        s.refresh();
        s.refresh();
        assertThat(s.modeFor("acme")).isEqualTo(new StepMode("acme", IntentMode.ON, 4L, StepMode.Source.STORED));
        assertThat(s.current("acme").flags()).containsExactly(ModeView.FLAG_OUTSIDE_CHANGE);
        verify(audit, times(1)).auditIntentModeOutsideChange("acme", "on", 4L, "OFF", 5L);

        stored("acme", "ON", 4); // put back
        s.refresh();
        assertThat(s.current("acme").flags()).isEmpty();

        stored.removeIf(r -> r.getWsTenantName().equals("acme")); // the row deleted: found again, recorded again
        s.refresh();
        assertThat(s.current("acme").flags()).containsExactly(ModeView.FLAG_OUTSIDE_CHANGE);
        verify(audit).auditIntentModeOutsideChange("acme", "on", 4L, null, null);
    }

    @Test
    @DisplayName("a stored row with no history doesn't decide anything: the starting value runs, and it's flagged")
    void rowWithoutHistory() {
        stored.add(row("acme", "OFF", 1));
        IntentModeService s = started("on");
        assertThat(s.modeFor("acme").mode()).isEqualTo(IntentMode.ON);
        assertThat(s.modeFor("acme").source()).isEqualTo(StepMode.Source.STARTING_VALUE);
        assertThat(s.current("acme").flags()).contains(ModeView.FLAG_OUTSIDE_CHANGE, ModeView.FLAG_STARTING_VALUE);
        verify(audit).auditIntentModeOutsideChange("acme", null, -1L, "OFF", 1L);
    }

    @Test
    @DisplayName("a history entry naming no known state is treated as On")
    void unknownStateIsOn() {
        latest.add(change("acme", "MAYBE", 2, "x"));
        stored.add(row("acme", "MAYBE", 2));
        IntentModeService s = started("off");
        assertThat(s.modeFor("acme").mode()).isEqualTo(IntentMode.ON);
    }

    @Test
    @DisplayName("a step with no tenant runs in the strictest state of the tenants with a sign-in, else the starting value")
    void strictest() {
        stored("a", "OFF", 1);
        stored("b", "WATCH", 1);
        IntentModeService s = started("off");
        when(issuers.linkedTenants()).thenReturn(Set.of("a", "b"));
        assertThat(s.strictest()).isEqualTo(IntentMode.WATCH);
        assertThat(s.modeFor(null)).isEqualTo(new StepMode(null, IntentMode.WATCH, 0L, StepMode.Source.STRICTEST));
        assertThat(s.modeFor(" ").source()).isEqualTo(StepMode.Source.STRICTEST);
        when(issuers.linkedTenants()).thenReturn(Set.of("a", "unstored"));
        assertThat(s.strictest()).as("an unstored tenant counts with the starting value").isEqualTo(IntentMode.OFF);
        when(issuers.linkedTenants()).thenReturn(Set.of("a", "b", "c"));
        stored("c", "ON", 1);
        s.refresh();
        assertThat(s.strictest()).isEqualTo(IntentMode.ON);
        when(issuers.linkedTenants()).thenReturn(Set.of());
        assertThat(s.strictest()).isEqualTo(IntentMode.OFF);
    }

    @Test
    @DisplayName("history pages: newest first; the next page from an entry of the same tenant only; size 1 to 100")
    void historyPages() {
        IntentModeService s = started("on");
        IntentModeChangeEntity anchor = change("acme", "ON", 3, "gw-admin");
        IntentModeChangeEntity older = change("acme", "OFF", 2, "");
        when(history.findNewest("acme", 100)).thenReturn(List.of(anchor));
        when(history.findById(anchor.getId())).thenReturn(Optional.of(anchor));
        when(history.findOlder("acme", anchor.getChangedAt(), anchor.getId(), 1)).thenReturn(List.of(older));

        List<IntentModeService.HistoryEntry> first = s.history("acme", 500, null);
        assertThat(first).extracting(IntentModeService.HistoryEntry::to).containsExactly("on");
        assertThat(first.get(0).changedBy()).isEqualTo("gw-admin");

        List<IntentModeService.HistoryEntry> next = s.history("acme", 0, anchor.getId());
        assertThat(next).singleElement().satisfies(e -> {
            assertThat(e.to()).isEqualTo("off");
            assertThat(e.changedBy()).as("no name recorded: the subject").isEqualTo("sub-");
            assertThat(e.version()).isEqualTo(2L);
        });

        assertThat(s.history("other", 10, anchor.getId())).isEmpty();
        assertThat(s.history("acme", 10, UUID.randomUUID())).isEmpty();
        verify(history, never()).findOlder(eq("other"), any(), any(), anyInt());
    }
}
