package com.ws.wsAgenticSecurityGateway.intent.mode;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorSetting;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.transaction.support.TransactionOperations;

import java.time.Clock;
import java.time.Instant;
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
 * Each tenant's intent state (M0b, steps 8 and 9): read from the database at startup and on refresh, never on a step;
 * the history's latest entry decides; an older read never wins; a failed read keeps the last states; a stored row that
 * disagrees with the history is flagged and recorded once; the strictest state covers steps with no tenant. An admin's
 * change is refused when made from an old reading, stores the starting state first when there is none, counts from the
 * next step, and is mirrored to the audit trail; the refresh stores the starting state for tenants that have none.
 */
class IntentModeServiceTest {

    private static final LocalDateTime T0 = LocalDateTime.of(2026, 12, 13, 0, 0);

    private IntentModeRepository modes;
    private IntentModeChangeRepository history;
    private IssuerTenants issuers;
    private GatewayAuditService audit;
    private final List<IntentModeChangeEntity> latest = new ArrayList<>();
    private final List<IntentModeEntity> stored = new ArrayList<>();
    /** Every history entry the service wrote, in order. */
    private final List<IntentModeChangeEntity> written = new ArrayList<>();
    private final List<Object> published = new ArrayList<>();
    private final ApplicationEventPublisher events = published::add;
    private final Clock clock = Clock.fixed(Instant.parse("2026-12-13T05:00:00.123456789Z"), ZoneOffset.UTC);
    private boolean seedWrites = false;
    private boolean backgroundJobs = true;

    @BeforeEach
    void setUp() {
        modes = mock(IntentModeRepository.class);
        history = mock(IntentModeChangeRepository.class);
        issuers = mock(IssuerTenants.class);
        audit = mock(GatewayAuditService.class);
        when(modes.countModeKeys()).thenReturn(2L);
        when(history.findLatestPerTenant()).thenAnswer(call -> List.copyOf(latest));
        when(modes.findAll()).thenAnswer(call -> List.copyOf(stored));
        // the two tables, as the change and the seeding use them
        when(modes.insertIfAbsent(anyString(), anyString(), any(), anyString())).thenAnswer(call -> {
            String tenant = call.getArgument(0);
            if (stored.stream().anyMatch(r -> r.getWsTenantName().equals(tenant))) {
                return 0;
            }
            stored.add(IntentModeEntity.builder().wsTenantName(tenant).mode(call.getArgument(1)).version(0L)
                    .updatedAt(call.getArgument(2)).updatedBy("system").reason(call.getArgument(3)).build());
            return 1;
        });
        when(modes.findForUpdate(anyString())).thenAnswer(call -> stored.stream()
                .filter(r -> r.getWsTenantName().equals(call.getArgument(0))).findFirst());
        when(modes.save(any(IntentModeEntity.class))).thenAnswer(call -> call.getArgument(0));
        when(history.findLatest(anyString())).thenAnswer(call -> latest.stream()
                .filter(c -> c.getWsTenantName().equals(call.getArgument(0))).findFirst());
        when(history.save(any(IntentModeChangeEntity.class))).thenAnswer(call -> {
            IntentModeChangeEntity c = call.getArgument(0);
            written.add(c);
            latest.removeIf(l -> l.getWsTenantName().equals(c.getWsTenantName()));
            latest.add(c);
            return c;
        });
    }

    private IntentModeService service(String startingMode) {
        IntentProperties p = new IntentProperties();
        p.setStartingMode(startingMode);
        p.setModeSeedWrites(seedWrites);
        p.setBackgroundJobs(backgroundJobs);
        return new IntentModeService(p, modes, history, issuers, audit, TransactionOperations.withoutTransaction(),
                events, clock);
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
        when(history.findOlder("acme", 3L, 1)).thenReturn(List.of(older));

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
        verify(history, never()).findOlder(eq("other"), anyLong(), anyInt());
    }

    // ---- changes (step 9)

    private static final String WHY = "  trying Watch only before switching on  ";

    @Test
    @DisplayName("a change is stored with who made it and why, counts from the very next step, and is mirrored")
    void changeStored() {
        stored("acme", "ON", 3);
        when(issuers.linkedTenants()).thenReturn(Set.of("acme"));
        IntentModeService s = started("on");

        IntentModeService.ChangeResult result = s.change("acme", IntentMode.WATCH, 3L, WHY, "sub-1", "gw-admin",
                "req-1");

        assertThat(result).isInstanceOf(IntentModeService.Changed.class);
        ModeView view = ((IntentModeService.Changed) result).view();
        assertThat(view.state()).isEqualTo("watch");
        assertThat(view.version()).isEqualTo(4L);
        assertThat(view.changedBy()).isEqualTo("gw-admin");
        assertThat(view.reason()).as("trimmed").isEqualTo(WHY.strip());
        assertThat(view.changedAt()).as("to the microsecond the database keeps")
                .isEqualTo(Instant.parse("2026-12-13T05:00:00.123456Z"));
        assertThat(s.modeFor("acme")).as("no refresh needed").isEqualTo(
                new StepMode("acme", IntentMode.WATCH, 4L, StepMode.Source.STORED));

        assertThat(written).singleElement().satisfies(c -> {
            assertThat(c.getKind()).isEqualTo("ADMIN");
            assertThat(c.getFromMode()).isEqualTo("ON");
            assertThat(c.getToMode()).isEqualTo("WATCH");
            assertThat(c.getToVersion()).isEqualTo(4L);
            assertThat(c.getChangedBy()).isEqualTo("sub-1");
            assertThat(c.getChangedByName()).isEqualTo("gw-admin");
            assertThat(c.getReason()).isEqualTo(WHY.strip());
            assertThat(c.getRequestId()).isEqualTo("req-1");
        });
        IntentModeEntity row = stored.get(0);
        assertThat(row.getMode()).isEqualTo("WATCH");
        assertThat(row.getVersion()).isEqualTo(4L);
        assertThat(row.getUpdatedBy()).isEqualTo("sub-1");
        assertThat(published).containsExactly(new IntentModeChangedEvent("acme", IntentMode.ON, IntentMode.WATCH, 4L));
        verify(audit).auditIntentModeChanged("acme", "on", "watch", 4L, "sub-1", "gw-admin", WHY.strip(), "req-1");

        s.refresh();
        assertThat(s.current("acme").flags()).as("row and history agree").isEmpty();
    }

    @Test
    @DisplayName("a change made from an old reading is refused, nothing is written, and the answer is the setting now")
    void staleReadingRefused() {
        stored("acme", "ON", 3);
        when(issuers.linkedTenants()).thenReturn(Set.of("acme"));
        IntentModeService s = started("on");
        stored("acme", "OFF", 5); // another gateway changed it twice since this one last read

        IntentModeService.ChangeResult result = s.change("acme", IntentMode.WATCH, 3L, WHY, "sub-1", "gw-admin",
                "req-1");

        assertThat(result).isInstanceOf(IntentModeService.Conflict.class);
        assertThat(((IntentModeService.Conflict) result).current().version()).isEqualTo(5L);
        assertThat(((IntentModeService.Conflict) result).current().state()).isEqualTo("off");
        assertThat(s.modeFor("acme").version()).as("and this gateway is brought up to date").isEqualTo(5L);
        assertThat(written).isEmpty();
        assertThat(stored.get(0).getMode()).isEqualTo("OFF");
        assertThat(published).isEmpty();
        verify(audit, never()).auditIntentModeChanged(any(), any(), any(), anyLong(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("asking for the state the tenant is already in writes nothing")
    void sameStateUnchanged() {
        stored("acme", "ON", 3);
        when(issuers.linkedTenants()).thenReturn(Set.of("acme"));
        IntentModeService s = started("on");
        IntentModeService.ChangeResult result = s.change("acme", IntentMode.ON, 3L, WHY, "sub-1", "gw-admin", "r");
        assertThat(result).isInstanceOf(IntentModeService.Unchanged.class);
        assertThat(((IntentModeService.Unchanged) result).view().version()).isEqualTo(3L);
        assertThat(written).isEmpty();
        assertThat(published).isEmpty();
    }

    @Test
    @DisplayName("a tenant with nothing stored: its starting state is stored first, then the change, together")
    void firstChangeStoresStartingValue() {
        when(issuers.linkedTenants()).thenReturn(Set.of("acme"));
        IntentModeService s = started("on");
        assertThat(s.current("acme").version()).isZero();

        IntentModeService.ChangeResult result = s.change("acme", IntentMode.OFF, 0L, WHY, "sub-1", "gw-admin", "r-9");

        assertThat(result).isInstanceOf(IntentModeService.Changed.class);
        assertThat(written).extracting(c -> c.getKind() + ":" + c.getFromMode() + ">" + c.getToMode() + "@"
                + c.getToVersion() + " by " + c.getChangedBy() + " (" + c.getReason() + ") " + c.getRequestId())
                .containsExactly("SEED:null>ON@0 by system (Starting value) r-9",
                        "ADMIN:ON>OFF@1 by sub-1 (" + WHY.strip() + ") r-9");
        assertThat(s.modeFor("acme")).isEqualTo(new StepMode("acme", IntentMode.OFF, 1L, StepMode.Source.STORED));
        assertThat(s.current("acme").flags()).isEmpty();
    }

    @Test
    @DisplayName("no state, or a reason under 10 or over 500 characters or holding control characters: refused, "
            + "nothing read or written")
    void badRequestsRefused() {
        stored("acme", "ON", 3);
        when(issuers.linkedTenants()).thenReturn(Set.of("acme"));
        IntentModeService s = started("on");
        clearInvocations(modes, history);
        for (String reason : new String[]{null, "", "   ", "too short", " 123456789 ", "x".repeat(501),
                "a reason with \u0000 in it", "a reason with \u001b[31m colour"}) {
            assertThat(s.change("acme", IntentMode.OFF, 3L, reason, "sub-1", "gw-admin", "r"))
                    .as("reason %s", reason).isInstanceOf(IntentModeService.InvalidReason.class);
        }
        assertThat(s.change("acme", null, 3L, WHY, "sub-1", "gw-admin", "r"))
                .isInstanceOf(IntentModeService.InvalidReason.class);
        verifyNoInteractions(modes, history);

        assertThat(IntentModeService.validReason("1234567890")).as("10 is enough").isTrue();
        assertThat(IntentModeService.validReason("x".repeat(500))).as("500 is the most").isTrue();
        assertThat(IntentModeService.validReason("line one\nline two\tand a tab")).isTrue();
        assertThat(IntentModeService.validReason("\uD83D\uDE00".repeat(500))).as("counted in characters").isTrue();
    }

    @Test
    @DisplayName("a tenant with no working sign-in can't be changed here")
    void notLinked() {
        when(issuers.linkedTenants()).thenReturn(Set.of("other"));
        IntentModeService s = started("on");
        assertThat(s.change("acme", IntentMode.OFF, 0L, WHY, "sub-1", "gw-admin", "r"))
                .isInstanceOf(IntentModeService.NotLinked.class);
        assertThat(s.change(null, IntentMode.OFF, 0L, WHY, "sub-1", "gw-admin", "r"))
                .isInstanceOf(IntentModeService.NotLinked.class);
        assertThat(written).isEmpty();
    }

    @Test
    @DisplayName("the database failing, or a lock wait running out of time: unavailable, and the state stays")
    void unavailable() {
        stored("acme", "ON", 3);
        when(issuers.linkedTenants()).thenReturn(Set.of("acme"));
        IntentModeService s = started("on");
        org.mockito.Mockito.doThrow(new QueryTimeoutException("lock wait")).when(modes).findForUpdate("acme");
        assertThat(s.change("acme", IntentMode.OFF, 3L, WHY, "sub-1", "gw-admin", "r"))
                .isInstanceOf(IntentModeService.Unavailable.class);
        assertThat(s.modeFor("acme")).isEqualTo(new StepMode("acme", IntentMode.ON, 3L, StepMode.Source.STORED));
        assertThat(published).isEmpty();
    }

    @Test
    @DisplayName("a change after an outside edit writes row and history together, so the flag ends")
    void changeHealsOutsideEdit() {
        stored("acme", "ON", 4);
        stored.removeIf(r -> r.getWsTenantName().equals("acme"));
        stored.add(row("acme", "OFF", 5)); // edited directly
        when(issuers.linkedTenants()).thenReturn(Set.of("acme"));
        IntentModeService s = started("on");
        assertThat(s.current("acme").flags()).containsExactly(ModeView.FLAG_OUTSIDE_CHANGE);
        assertThat(s.current("acme").version()).as("the history's version is what the page shows").isEqualTo(4L);

        assertThat(s.change("acme", IntentMode.WATCH, 4L, WHY, "sub-1", "gw-admin", "r"))
                .isInstanceOf(IntentModeService.Changed.class);
        assertThat(s.current("acme").flags()).isEmpty();
        assertThat(stored.get(0).getMode()).isEqualTo("WATCH");
        assertThat(stored.get(0).getVersion()).isEqualTo(5L);
        s.refresh();
        assertThat(s.current("acme").flags()).isEmpty();
    }

    @Test
    @DisplayName("a listener or the audit mirror failing doesn't undo a stored change")
    void sideEffectsCantUndo() {
        stored("acme", "ON", 1);
        when(issuers.linkedTenants()).thenReturn(Set.of("acme"));
        IntentProperties p = new IntentProperties();
        p.setStartingMode("on");
        IntentModeService s = new IntentModeService(p, modes, history, issuers, audit,
                TransactionOperations.withoutTransaction(), event -> {
                    throw new IllegalStateException("listener broke");
                }, clock);
        s.afterSingletonsInstantiated();
        org.mockito.Mockito.doThrow(new IllegalStateException("audit down")).when(audit)
                .auditIntentModeChanged(any(), any(), any(), anyLong(), any(), any(), any(), any());
        assertThat(s.change("acme", IntentMode.OFF, 1L, WHY, "sub-1", null, null))
                .isInstanceOf(IntentModeService.Changed.class);
        assertThat(s.modeFor("acme").mode()).isEqualTo(IntentMode.OFF);
        assertThat(written).singleElement().satisfies(c -> {
            assertThat(c.getChangedByName()).isNull();
            assertThat(c.getRequestId()).isNull();
        });
        assertThat(s.current("acme").changedBy()).as("no user name: the subject").isEqualTo("sub-1");
    }

    // ---- storing the starting state (step 9)

    @Test
    @DisplayName("the refresh stores the starting state for each tenant with a sign-in and nothing stored, once")
    void seeding() {
        seedWrites = true;
        stored("a", "OFF", 2);
        when(issuers.linkedTenants()).thenReturn(Set.of("a", "b"));
        IntentModeService s = started("watch");
        assertThat(s.modeFor("b").source()).isEqualTo(StepMode.Source.STARTING_VALUE);

        s.refresh();
        assertThat(written).extracting(c -> c.getWsTenantName() + ":" + c.getKind() + ":" + c.getToMode() + "@"
                + c.getToVersion() + ":" + c.getRequestId()).containsExactly("b:SEED:WATCH@0:null");
        assertThat(s.modeFor("b")).isEqualTo(new StepMode("b", IntentMode.WATCH, 0L, StepMode.Source.STORED));
        assertThat(s.current("b").flags()).isEmpty();
        verify(modes, never()).insertIfAbsent(eq("a"), anyString(), any(), anyString());

        s.refresh();
        assertThat(written).as("stored once").hasSize(1);
        assertThat(published).as("storing the starting state is not a change").isEmpty();
        verify(audit, never()).auditIntentModeChanged(any(), any(), any(), anyLong(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("nothing is stored by the refresh unless both settings allow it, and never by a step")
    void seedingNeedsBothSettings() {
        when(issuers.linkedTenants()).thenReturn(Set.of("b"));
        seedWrites = false;
        IntentModeService off = started("on");
        off.refresh();
        seedWrites = true;
        backgroundJobs = false;
        IntentModeService noJobs = started("on");
        noJobs.refresh();
        backgroundJobs = true;
        IntentModeService on = started("on");
        for (int i = 0; i < 100; i++) {
            on.modeFor("b");
        }
        verify(modes, never()).insertIfAbsent(anyString(), anyString(), any(), anyString());
        assertThat(written).isEmpty();
    }

    @Test
    @DisplayName("a tenant the refresh can't store a starting state for keeps running in the starting state")
    void seedingFailureKeepsStartingValue() {
        seedWrites = true;
        when(issuers.linkedTenants()).thenReturn(Set.of("b"));
        // doThrow: stubbing with when() would run the table stand-in once and store a row
        org.mockito.Mockito.doThrow(new QueryTimeoutException("db slow")).when(modes)
                .insertIfAbsent(eq("b"), anyString(), any(), anyString());
        IntentModeService s = started("on");
        s.refresh();
        assertThat(s.modeFor("b")).isEqualTo(new StepMode("b", IntentMode.ON, 0L, StepMode.Source.STARTING_VALUE));
        assertThat(s.current("b").flags()).doesNotContain(ModeView.FLAG_STALE);
    }
    // ── Build order step 44: doors ──────────────────────────────────────────────────────────────────────────

    private static DoorRegistry.Door door(String tenant, String app, DoorSetting setting, long version) {
        return new DoorRegistry.Door(UUID.randomUUID(), tenant, app, app, true, app, setting, true, version, null,
                null, null, null, true);
    }

    @Test
    @DisplayName("Watch only on one door leaves another door on the tenant's On")
    void doorOwnSetting() {
        stored("acme", "ON", 3);
        IntentModeService s = started("off");
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.door(anyString(), anyString())).thenReturn(Optional.empty());
        when(doors.door("acme", "agent-console"))
                .thenReturn(Optional.of(door("acme", "agent-console", DoorSetting.WATCH, 2)));
        when(doors.door("acme", "support-portal"))
                .thenReturn(Optional.of(door("acme", "support-portal", DoorSetting.FOLLOW, 1)));
        s.setDoorRegistry(doors);
        assertThat(s.modeFor("acme", "agent-console"))
                .isEqualTo(new StepMode("acme", IntentMode.WATCH, 2L, StepMode.Source.DOOR, "agent-console"));
        assertThat(s.modeFor("acme", "support-portal"))
                .isEqualTo(new StepMode("acme", IntentMode.ON, 3L, StepMode.Source.STORED, "support-portal"));
        // an app that is no door, and a step with no door, run in the tenant's own setting
        assertThat(s.modeFor("acme", "mcp-client-stateful"))
                .isEqualTo(new StepMode("acme", IntentMode.ON, 3L, StepMode.Source.STORED));
        assertThat(s.modeFor("acme", null)).isEqualTo(new StepMode("acme", IntentMode.ON, 3L, StepMode.Source.STORED));
        // a door's own setting never applies with no tenant
        assertThat(s.modeFor(null, "agent-console").source()).isEqualTo(StepMode.Source.STRICTEST);
        // back to following the tenant: On again
        when(doors.door("acme", "agent-console"))
                .thenReturn(Optional.of(door("acme", "agent-console", DoorSetting.FOLLOW, 3)));
        assertThat(s.modeFor("acme", "agent-console"))
                .isEqualTo(new StepMode("acme", IntentMode.ON, 3L, StepMode.Source.STORED, "agent-console"));
    }

    @Test
    @DisplayName("a door that can't be read isn't taken as following the tenant: the caller's safe side applies")
    void doorUnreadable() {
        stored("acme", "WATCH", 1);
        IntentModeService s = started("off");
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.door(anyString(), anyString())).thenThrow(new IllegalStateException("broken"));
        s.setDoorRegistry(doors);
        assertThatThrownBy(() -> s.modeFor("acme", "agent-console")).isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("a step with no tenant counts a door's own stricter setting too")
    void strictestCountsDoors() {
        stored("a", "OFF", 1);
        stored("b", "OFF", 1);
        IntentModeService s = started("off");
        when(issuers.linkedTenants()).thenReturn(Set.of("a", "b"));
        assertThat(s.strictest()).isEqualTo(IntentMode.OFF);
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.strictestOwn(Set.of("a", "b"))).thenReturn(IntentMode.WATCH);
        s.setDoorRegistry(doors);
        assertThat(s.strictest()).isEqualTo(IntentMode.WATCH);
        assertThat(s.modeFor(null).mode()).isEqualTo(IntentMode.WATCH);
    }
}
