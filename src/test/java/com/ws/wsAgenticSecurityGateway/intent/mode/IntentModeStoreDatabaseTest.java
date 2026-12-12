package com.ws.wsAgenticSecurityGateway.intent.mode;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.entity.GatewayAuthConfigEntity;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.lang.reflect.Method;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The intent state tables on a real, freshly created database (M0b, steps 8 and 9): the gateway creates both with their
 * keys (or doesn't start); each version appears once per tenant; history can only be added to; the latest entry per
 * tenant and the history pages come back right; a direct edit of the stored row is found on the next refresh. A
 * tenant's starting state is stored once even when two writers race; of two changes made from the same reading one is
 * stored and one refused; a change waiting on a lock gives up in time and writes nothing; a change after a direct edit
 * puts row and history back in step; the refresh stores the starting state for a tenant with a sign-in.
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

    @Autowired
    private GatewayAuthConfigRepository authConfigs;

    @Autowired
    private IssuerTenants issuerTenants;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private IntentProperties properties;

    @Autowired
    private GatewayAuditService audit;

    private final List<UUID> links = new ArrayList<>();

    private static final String WHY = "changed by the database test";

    /** Gives the tenant a working sign-in, as changes need. */
    private void link(String forTenant) {
        String issuer = "https://login.example.com/realms/" + forTenant;
        links.add(authConfigs.save(GatewayAuthConfigEntity.builder().wsTenantName(forTenant).authMode("oauth2")
                .issuerUri(issuer).jwksUri(issuer + "/certs").enabled(true).build()).getId());
        issuerTenants.invalidate();
        // read once here: while one caller re-reads the sign-in settings, a concurrent caller keeps the previous list,
        // and a tenant is linked well before anyone changes its state
        assertThat(issuerTenants.linkedTenants()).contains(forTenant);
    }

    @AfterEach
    void unlink() {
        links.forEach(authConfigs::deleteById);
        issuerTenants.invalidate();
    }

    private long count(String sql, Object... args) {
        return jdbc.queryForObject(sql, Long.class, args);
    }

    /** Runs both at once, from a common start line, and gives back both answers. */
    private static <T> List<T> together(Supplier<T> first, Supplier<T> second) throws Exception {
        CyclicBarrier start = new CyclicBarrier(2);
        CompletableFuture<T> a = CompletableFuture.supplyAsync(() -> {
            await(start);
            return first.get();
        });
        CompletableFuture<T> b = CompletableFuture.supplyAsync(() -> {
            await(start);
            return second.get();
        });
        return List.of(a.get(20, TimeUnit.SECONDS), b.get(20, TimeUnit.SECONDS));
    }

    private static void await(CyclicBarrier barrier) {
        try {
            barrier.await(10, TimeUnit.SECONDS);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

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
    @DisplayName("fresh install: both tables have their keys, so the gateway started")
    void freshInstall() {
        assertThat(modes.countModeKeys()).isEqualTo(2L);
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
    @DisplayName("history pages come newest version first, continue from an entry, and stay inside the tenant")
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

    // ---- changes (step 9)

    @Test
    @DisplayName("two writers storing the starting state at the same moment: it is stored once, with one history entry")
    void startingStateStoredOnce() throws Exception {
        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        Supplier<Integer> writer = () -> tx.execute(status -> {
            int written = modes.insertIfAbsent(tenant, "ON", t0, IntentModeService.SEED_REASON);
            sleep(300); // keep the transaction open, so the other writer has to wait on it
            return written;
        });
        List<Integer> results = together(writer, writer);
        assertThat(results).containsExactlyInAnyOrder(1, 0);
        assertThat(count("select count(*) from ws_agentic_security.intent_mode where ws_tenant_name = ?", tenant))
                .isEqualTo(1L);
    }

    @Test
    @DisplayName("two changes made from the same reading at the same moment: one is stored, the other refused")
    void parallelChangesOneRefused() throws Exception {
        link(tenant);
        List<IntentModeService.ChangeResult> results = together(
                () -> service.change(tenant, IntentMode.WATCH, 0L, WHY, "sub-a", "admin-a", "req-a"),
                () -> service.change(tenant, IntentMode.ON, 0L, WHY, "sub-b", "admin-b", "req-b"));
        assertThat(results).as("answers %s", results).filteredOn(r -> r instanceof IntentModeService.Changed)
                .hasSize(1);
        assertThat(results).as("answers %s", results).filteredOn(r -> r instanceof IntentModeService.Conflict)
                .hasSize(1);
        assertThat(count("select count(*) from ws_agentic_security.intent_mode_change where ws_tenant_name = ? "
                + "and kind = 'SEED'", tenant)).as("the starting state stored once").isEqualTo(1L);
        assertThat(count("select count(*) from ws_agentic_security.intent_mode_change where ws_tenant_name = ? "
                + "and kind = 'ADMIN'", tenant)).isEqualTo(1L);
        assertThat(count("select version from ws_agentic_security.intent_mode where ws_tenant_name = ?", tenant))
                .isEqualTo(1L);
    }

    @Test
    @DisplayName("a change stores the row and its history entry together, with who and why; the refresh agrees")
    void changeStoredTogether() {
        link(tenant);
        IntentMode starting = properties.startingModeValue();
        IntentMode target = starting == IntentMode.ON ? IntentMode.WATCH : IntentMode.ON;
        IntentModeService.ChangeResult result = service.change(tenant, target, 0L, "  " + WHY + "  ", "sub-a",
                "admin-a", "req-1");
        assertThat(result).isInstanceOf(IntentModeService.Changed.class);
        IntentModeEntity row = modes.findById(tenant).orElseThrow();
        assertThat(row.getMode()).isEqualTo(target.name());
        assertThat(row.getVersion()).isEqualTo(1L);
        assertThat(row.getUpdatedBy()).isEqualTo("sub-a");
        assertThat(row.getReason()).isEqualTo(WHY);
        List<IntentModeService.HistoryEntry> entries = service.history(tenant, 10, null);
        assertThat(entries).extracting(e -> e.kind() + ":" + e.from() + ">" + e.to() + "@" + e.version() + " by "
                + e.changedBy()).containsExactly("ADMIN:" + starting.wire() + ">" + target.wire() + "@1 by admin-a",
                "SEED:null>" + starting.wire() + "@0 by system");
        service.refresh();
        assertThat(service.current(tenant).flags()).isEmpty();
        assertThat(service.modeFor(tenant)).isEqualTo(new StepMode(tenant, target, 1L, StepMode.Source.STORED));
    }

    @Test
    @DisplayName("a change waiting on a lock someone else holds gives up within its time limit and writes nothing")
    void lockWaitGivesUp() throws Exception {
        link(tenant);
        modes.save(IntentModeEntity.builder().wsTenantName(tenant).mode("ON").version(0L).updatedAt(t0)
                .updatedBy("system").reason(IntentModeService.SEED_REASON).build());
        history.save(change(tenant, "ON", 0));
        service.refresh();
        CountDownLatch locked = new CountDownLatch(1);
        CompletableFuture<Void> holder = CompletableFuture.runAsync(() ->
                new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
                    jdbc.queryForList("select * from ws_agentic_security.intent_mode where ws_tenant_name = ? "
                            + "for update", tenant);
                    locked.countDown();
                    sleep(6000);
                }));
        assertThat(locked.await(10, TimeUnit.SECONDS)).isTrue();
        long started = System.nanoTime();
        IntentModeService.ChangeResult result = service.change(tenant, IntentMode.OFF, 0L, WHY, "sub-a", "admin-a",
                "req-1");
        Duration took = Duration.ofNanos(System.nanoTime() - started);
        holder.get(20, TimeUnit.SECONDS);

        assertThat(result).isInstanceOf(IntentModeService.Unavailable.class);
        assertThat(took).as("gave up near its 2 second limit, not after the 6 second lock").isLessThan(
                Duration.ofMillis(4500));
        assertThat(modes.findById(tenant).orElseThrow().getMode()).isEqualTo("ON");
        assertThat(count("select count(*) from ws_agentic_security.intent_mode_change where ws_tenant_name = ? "
                + "and kind = 'ADMIN'", tenant)).isZero();
        assertThat(service.modeFor(tenant).mode()).isEqualTo(IntentMode.ON);
    }

    @Test
    @DisplayName("a change after a direct edit of the stored row writes both again, so they agree and the flag ends")
    void changeAfterDirectEdit() {
        link(tenant);
        IntentMode starting = properties.startingModeValue();
        IntentMode first = starting == IntentMode.ON ? IntentMode.OFF : IntentMode.ON;
        assertThat(service.change(tenant, first, 0L, WHY, "sub-a", "admin-a", "r1"))
                .isInstanceOf(IntentModeService.Changed.class);
        jdbc.update("update ws_agentic_security.intent_mode set mode = 'WATCH', version = 7 where ws_tenant_name = ?",
                tenant);
        service.refresh();
        assertThat(service.current(tenant).flags()).contains(ModeView.FLAG_OUTSIDE_CHANGE);
        assertThat(service.current(tenant).version()).isEqualTo(1L);

        assertThat(service.change(tenant, IntentMode.WATCH, 1L, WHY, "sub-a", "admin-a", "r2"))
                .isInstanceOf(IntentModeService.Changed.class);
        IntentModeEntity row = modes.findById(tenant).orElseThrow();
        assertThat(row.getVersion()).isEqualTo(2L);
        assertThat(row.getMode()).isEqualTo("WATCH");
        service.refresh();
        assertThat(service.current(tenant).flags()).isEmpty();
    }

    @Test
    @DisplayName("the refresh stores the starting state for a tenant with a sign-in and nothing stored, once")
    void refreshStoresStartingState() {
        link(tenant);
        IntentProperties seeding = new IntentProperties();
        seeding.setStartingMode("watch");
        seeding.setModeSeedWrites(true);
        seeding.setBackgroundJobs(true);
        IntentModeService gateway = new IntentModeService(seeding, modes, history, issuerTenants, audit,
                transactionManager, event -> { });
        gateway.afterSingletonsInstantiated();
        assertThat(gateway.modeFor(tenant).source()).isEqualTo(StepMode.Source.STARTING_VALUE);

        gateway.refresh();
        gateway.refresh();
        assertThat(gateway.modeFor(tenant)).isEqualTo(new StepMode(tenant, IntentMode.WATCH, 0L,
                StepMode.Source.STORED));
        assertThat(count("select count(*) from ws_agentic_security.intent_mode_change where ws_tenant_name = ?",
                tenant)).isEqualTo(1L);
        assertThat(modes.findById(tenant).orElseThrow().getUpdatedBy()).isEqualTo("system");
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
