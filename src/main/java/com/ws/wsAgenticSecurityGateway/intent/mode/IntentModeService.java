package com.ws.wsAgenticSecurityGateway.intent.mode;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Each tenant's intent state (M0b, step 8): Off, Watch only or On, as its history records it.
 *
 * <p>The states are read from the database at startup (a failure stops the gateway) and again every
 * {@code ws.gateway.intent.mode-refresh-ms}; a step reads them from memory only, never from the database. The state
 * enforced for a tenant is its latest history entry. A tenant with no history runs in the gateway's starting value. A
 * step whose tenant isn't known runs in the strictest state any tenant with a working sign-in is in.
 *
 * <p>A refresh never goes back to an older version. If it fails, the last states read stay in use and the admin page
 * says the setting can't be refreshed. If a tenant's stored row disagrees with its history (changed outside the
 * gateway), the history keeps deciding; the page flags it and one record is written each time it's found.
 */
@Slf4j
@Service
public class IntentModeService implements IntentModeSource, SmartInitializingSingleton {

    static final String STARTUP_READ_FAILED =
            "The intent settings couldn't be read from the database, so the gateway didn't start.";
    static final String KEYS_MISSING =
            "The intent settings tables are missing their keys, so the gateway didn't start.";
    static final int MAX_PAGE = 100;
    private static final Duration WARN_EVERY = Duration.ofMinutes(1);

    /** A tenant's latest history entry. */
    record Entry(IntentMode mode, long version, Instant changedAt, String changedBy, String changedByName,
                 String reason) {
    }

    /** What the gateway knows: each tenant's latest entry, who was changed outside it, and whether reads fail. */
    record Snapshot(Map<String, Entry> byTenant, Set<String> outsideChange, Instant refreshFailingSince) {
        static final Snapshot EMPTY = new Snapshot(Map.of(), Set.of(), null);
    }

    /** One history entry as the admin page shows it. */
    public record HistoryEntry(UUID id, String kind, String from, String to, long version, Instant changedAt,
                               String changedBy, String reason) {
    }

    private final IntentModeRepository modes;
    private final IntentModeChangeRepository history;
    private final IssuerTenants issuerTenants;
    private final GatewayAuditService audit;
    private final Clock clock;
    private final IntentMode startingValue;
    private final AtomicReference<Snapshot> snapshot = new AtomicReference<>(Snapshot.EMPTY);
    private volatile Instant lastWarn = Instant.EPOCH;

    @Autowired
    public IntentModeService(IntentProperties properties, IntentModeRepository modes,
                             IntentModeChangeRepository history, IssuerTenants issuerTenants,
                             GatewayAuditService audit) {
        this(properties, modes, history, issuerTenants, audit, Clock.systemUTC());
    }

    IntentModeService(IntentProperties properties, IntentModeRepository modes, IntentModeChangeRepository history,
                      IssuerTenants issuerTenants, GatewayAuditService audit, Clock clock) {
        this.modes = modes;
        this.history = history;
        this.issuerTenants = issuerTenants;
        this.audit = audit;
        this.clock = clock;
        this.startingValue = properties.startingModeValue();
        log.info("Intent: starting state {} (from {})", startingValue.wire(), properties.startingModeKey());
    }

    /** The first read, before the gateway takes requests: a failure stops startup. */
    @Override
    public void afterSingletonsInstantiated() {
        long keys;
        Snapshot read;
        try {
            keys = modes.countModeKeys();
            read = read(Snapshot.EMPTY);
        } catch (RuntimeException e) {
            throw new IllegalStateException(STARTUP_READ_FAILED, e);
        }
        if (keys != 2) {
            throw new IllegalStateException(KEYS_MISSING + " (found " + keys
                    + " of 2: the intent_mode primary key and uk_intent_mode_change_version)");
        }
        snapshot.set(read);
        log.info("Intent states loaded: {} tenant(s) stored, the rest use the starting state {}",
                read.byTenant().size(), startingValue.wire());
    }

    /** Read the states again. A failure keeps the last states read. */
    @Scheduled(fixedDelayString = "${ws.gateway.intent.mode-refresh-ms:5000}",
            initialDelayString = "${ws.gateway.intent.mode-refresh-ms:5000}")
    public void refresh() {
        Snapshot current = snapshot.get();
        Snapshot read;
        try {
            read = read(current);
        } catch (RuntimeException e) {
            Instant now = clock.instant();
            while (current.refreshFailingSince() == null) {
                Snapshot failing = new Snapshot(current.byTenant(), current.outsideChange(), now);
                if (snapshot.compareAndSet(current, failing)) {
                    break;
                }
                current = snapshot.get();
            }
            if (Duration.between(lastWarn, now).compareTo(WARN_EVERY) >= 0) {
                lastWarn = now;
                log.warn("The intent states couldn't be read again ({}); the last states read stay in use",
                        e.getClass().getSimpleName());
            }
            return;
        }
        while (!snapshot.compareAndSet(current, read)) {
            current = snapshot.get();
            read = merge(current, read); // something newer arrived meanwhile: keep the higher version per tenant
        }
        if (current.refreshFailingSince() != null) {
            log.info("The intent states can be read again");
        }
    }

    @Override
    public StepMode modeFor(String tenant) {
        if (tenant == null || tenant.isBlank()) {
            return new StepMode(tenant, strictest(), 0L, StepMode.Source.STRICTEST);
        }
        Entry entry = snapshot.get().byTenant().get(tenant);
        if (entry != null) {
            return new StepMode(tenant, entry.mode(), entry.version(), StepMode.Source.STORED);
        }
        return new StepMode(tenant, startingValue, 0L, StepMode.Source.STARTING_VALUE);
    }

    @Override
    public IntentMode strictest() {
        Set<String> linked = issuerTenants == null ? Set.of() : issuerTenants.linkedTenants();
        if (linked.isEmpty()) {
            return startingValue;
        }
        IntentMode strictest = null;
        for (String tenant : linked) {
            IntentMode mode = modeFor(tenant).mode();
            strictest = strictest == null ? mode : IntentMode.stricter(strictest, mode);
        }
        return strictest;
    }

    @Override
    public IntentMode startingValue() {
        return startingValue;
    }

    /** A tenant's state as the admin page shows it, from memory. */
    public ModeView current(String tenant) {
        Snapshot s = snapshot.get();
        Entry entry = tenant == null ? null : s.byTenant().get(tenant);
        List<String> flags = new ArrayList<>();
        if (entry == null) {
            flags.add(ModeView.FLAG_STARTING_VALUE);
        }
        if (tenant != null && s.outsideChange().contains(tenant)) {
            flags.add(ModeView.FLAG_OUTSIDE_CHANGE);
        }
        if (s.refreshFailingSince() != null) {
            flags.add(ModeView.FLAG_STALE);
        }
        if (entry == null) {
            return new ModeView(tenant, startingValue.wire(), 0L, null, null, null, false, List.copyOf(flags));
        }
        return new ModeView(tenant, entry.mode().wire(), entry.version(), entry.changedAt(),
                entry.changedByName() != null && !entry.changedByName().isBlank()
                        ? entry.changedByName() : entry.changedBy(),
                entry.reason(), true, List.copyOf(flags));
    }

    /**
     * A page of a tenant's history, newest first: the newest entries, or those older than {@code before} (an entry
     * of the same tenant; another tenant's entry gives an empty page).
     */
    public List<HistoryEntry> history(String tenant, int limit, UUID before) {
        int size = Math.max(1, Math.min(limit, MAX_PAGE));
        List<IntentModeChangeEntity> rows;
        if (before == null) {
            rows = history.findNewest(tenant, size);
        } else {
            Optional<IntentModeChangeEntity> anchor = history.findById(before)
                    .filter(a -> tenant != null && tenant.equals(a.getWsTenantName()));
            if (anchor.isEmpty()) {
                return List.of();
            }
            rows = history.findOlder(tenant, anchor.get().getChangedAt(), anchor.get().getId(), size);
        }
        List<HistoryEntry> out = new ArrayList<>(rows.size());
        for (IntentModeChangeEntity r : rows) {
            out.add(new HistoryEntry(r.getId(), r.getKind(), wire(r.getFromMode()), wire(r.getToMode()),
                    r.getToVersion() == null ? 0L : r.getToVersion(), instant(r.getChangedAt()),
                    r.getChangedByName() != null && !r.getChangedByName().isBlank()
                            ? r.getChangedByName() : r.getChangedBy(),
                    r.getReason()));
        }
        return out;
    }

    /** The latest entries over what was known: never an older version; plus who was changed outside the gateway. */
    private Snapshot read(Snapshot previous) {
        Map<String, Entry> byTenant = new HashMap<>(previous.byTenant());
        for (IntentModeChangeEntity row : orEmpty(history.findLatestPerTenant())) {
            if (row == null || row.getWsTenantName() == null) {
                continue;
            }
            Entry entry = entry(row);
            Entry known = byTenant.get(row.getWsTenantName());
            if (known == null || entry.version() > known.version()) {
                byTenant.put(row.getWsTenantName(), entry);
            }
        }
        Map<String, IntentModeEntity> stored = new HashMap<>();
        for (IntentModeEntity row : orEmpty(modes.findAll())) {
            if (row != null && row.getWsTenantName() != null) {
                stored.put(row.getWsTenantName(), row);
            }
        }
        Set<String> outside = new HashSet<>();
        Set<String> tenants = new HashSet<>(byTenant.keySet());
        tenants.addAll(stored.keySet());
        for (String tenant : tenants) {
            Entry entry = byTenant.get(tenant);
            IntentModeEntity row = stored.get(tenant);
            boolean agrees = entry != null && row != null && row.getVersion() != null
                    && row.getVersion() == entry.version()
                    && IntentMode.parse(row.getMode()).orElse(null) == entry.mode();
            if (!agrees) {
                outside.add(tenant);
                if (!previous.outsideChange().contains(tenant)) {
                    reportOutsideChange(tenant, entry, row);
                }
            }
        }
        return new Snapshot(Map.copyOf(byTenant), Set.copyOf(outside), null);
    }

    private static Snapshot merge(Snapshot newer, Snapshot read) {
        Map<String, Entry> byTenant = new HashMap<>(read.byTenant());
        newer.byTenant().forEach((tenant, entry) -> {
            Entry other = byTenant.get(tenant);
            if (other == null || entry.version() > other.version()) {
                byTenant.put(tenant, entry);
            }
        });
        return new Snapshot(Map.copyOf(byTenant), read.outsideChange(), read.refreshFailingSince());
    }

    private void reportOutsideChange(String tenant, Entry entry, IntentModeEntity row) {
        log.warn("Tenant {}'s stored intent state ({} v{}) disagrees with its history ({} v{}): it was changed outside "
                        + "the gateway; the history keeps deciding", tenant,
                row == null ? "none" : row.getMode(), row == null ? "-" : row.getVersion(),
                entry == null ? "none" : entry.mode().wire(), entry == null ? "-" : entry.version());
        if (audit != null) {
            try {
                audit.auditIntentModeOutsideChange(tenant, entry == null ? null : entry.mode().wire(),
                        entry == null ? -1L : entry.version(), row == null ? null : row.getMode(),
                        row == null ? null : row.getVersion());
            } catch (RuntimeException e) {
                log.warn("The outside change for tenant {} couldn't be recorded ({})", tenant,
                        e.getClass().getSimpleName());
            }
        }
    }

    private Entry entry(IntentModeChangeEntity row) {
        IntentMode mode = IntentMode.parse(row.getToMode()).orElseGet(() -> {
            log.warn("Tenant {}'s intent history names an unknown state; it is treated as On",
                    row.getWsTenantName());
            return IntentMode.ON;
        });
        return new Entry(mode, row.getToVersion() == null ? 0L : row.getToVersion(), instant(row.getChangedAt()),
                row.getChangedBy(), row.getChangedByName(), row.getReason());
    }

    private static String wire(String stored) {
        return stored == null ? null : IntentMode.parse(stored).map(IntentMode::wire).orElse(stored);
    }

    private static Instant instant(LocalDateTime utc) {
        return utc == null ? null : utc.toInstant(ZoneOffset.UTC);
    }

    private static <T> List<T> orEmpty(List<T> list) {
        return list == null ? List.of() : list;
    }
}
