package com.ws.wsAgenticSecurityGateway.intent.mode;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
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
 *
 * <p>An admin changes a tenant's state (step 9) in one short transaction that locks the tenant's row, so changes to one
 * tenant happen one at a time and a change made from an old reading of the setting is refused, not lost. The new state
 * counts on this gateway from the next step, and on every other gateway sharing the database from its next refresh. The
 * refresh also stores the starting state for a tenant with a sign-in and nothing stored, so each tenant's state is kept
 * from then on whatever the starting state later becomes.
 */
@Slf4j
@Service
public class IntentModeService implements IntentModeSource, SmartInitializingSingleton {

    static final String STARTUP_READ_FAILED =
            "The intent settings couldn't be read from the database, so the gateway didn't start.";
    static final String KEYS_MISSING =
            "The intent settings tables are missing their keys, so the gateway didn't start.";
    static final int MAX_PAGE = 100;
    /** A reason's length after trimming, in characters. */
    static final int REASON_MIN = 10;
    static final int REASON_MAX = 500;
    /** The longest a change may take, locks included, before it gives up and the admin is told to try again. */
    static final int CHANGE_TIMEOUT_SECONDS = 2;
    static final String SEED_REASON = "Starting value";
    static final String SYSTEM = "system";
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

    /** What an admin's change came to. */
    public sealed interface ChangeResult
            permits Changed, Unchanged, Conflict, NotLinked, InvalidReason, Unavailable {
    }

    /** Stored: the new state counts from the next step. */
    public record Changed(ModeView view) implements ChangeResult {
    }

    /** The tenant is already in that state: nothing was written. */
    public record Unchanged(ModeView view) implements ChangeResult {
    }

    /** The setting changed since the admin read it: nothing was written. {@code current} is the setting now. */
    public record Conflict(ModeView current) implements ChangeResult {
    }

    /** The tenant has no working sign-in, so its setting can't be changed from the admin page. */
    public record NotLinked() implements ChangeResult {
    }

    /** No state, or a reason that is too short, too long or holds control characters. */
    public record InvalidReason() implements ChangeResult {
    }

    /** The database couldn't be reached, or the change took too long: nothing was written. */
    public record Unavailable() implements ChangeResult {
    }

    /** What the change's transaction found and did. */
    private record Outcome(Kind kind, IntentMode from, Entry latest) {
        enum Kind { CHANGED, UNCHANGED, CONFLICT }
    }

    private final IntentModeRepository modes;
    private final IntentModeChangeRepository history;
    private final IssuerTenants issuerTenants;
    private final GatewayAuditService audit;
    private final TransactionOperations transactions;
    private final ApplicationEventPublisher events;
    private final Clock clock;
    private final IntentMode startingValue;
    private final boolean seedWrites;
    private final AtomicReference<Snapshot> snapshot = new AtomicReference<>(Snapshot.EMPTY);
    private volatile Instant lastWarn = Instant.EPOCH;
    private volatile Instant lastSeedWarn = Instant.EPOCH;
    /** The doors and their own settings (build order step 44); none in a bare test. */
    private volatile DoorRegistry doors;

    @Autowired
    public IntentModeService(IntentProperties properties, IntentModeRepository modes,
                             IntentModeChangeRepository history, IssuerTenants issuerTenants,
                             GatewayAuditService audit, PlatformTransactionManager transactionManager,
                             ApplicationEventPublisher events) {
        this(properties, modes, history, issuerTenants, audit, changeTransactions(transactionManager), events,
                Clock.systemUTC());
    }

    IntentModeService(IntentProperties properties, IntentModeRepository modes, IntentModeChangeRepository history,
                      IssuerTenants issuerTenants, GatewayAuditService audit, TransactionOperations transactions,
                      ApplicationEventPublisher events, Clock clock) {
        this.modes = modes;
        this.history = history;
        this.issuerTenants = issuerTenants;
        this.audit = audit;
        this.transactions = transactions;
        this.events = events;
        this.clock = clock;
        this.startingValue = properties.startingModeValue();
        this.seedWrites = properties.isModeSeedWrites() && properties.isBackgroundJobs();
        log.info("Intent: starting state {} (from {})", startingValue.wire(), properties.startingModeKey());
    }

    @Autowired(required = false)
    public void setDoorRegistry(DoorRegistry doors) {
        this.doors = doors;
    }

    /** One transaction per change, given up after {@link #CHANGE_TIMEOUT_SECONDS}. */
    private static TransactionOperations changeTransactions(PlatformTransactionManager transactionManager) {
        TransactionTemplate template = new TransactionTemplate(transactionManager);
        template.setTimeout(CHANGE_TIMEOUT_SECONDS);
        return template;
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
        if (seedWrites) {
            seedMissing(snapshot.get());
        }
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

    /**
     * The step's state through a door (build order step 44): the door's own setting when it has one, with the door's
     * version; else the tenant's setting, marked with the door. A door that can't be read isn't taken as following the
     * tenant: the failure reaches the caller, whose safe side is On.
     */
    @Override
    public StepMode modeFor(String tenant, String door) {
        StepMode tenantMode = modeFor(tenant);
        DoorRegistry registry = doors;
        if (tenant == null || tenant.isBlank() || door == null || registry == null) {
            return tenantMode;
        }
        Optional<DoorRegistry.Door> found = registry.door(tenant, door);
        if (found.isEmpty()) {
            return tenantMode;
        }
        IntentMode own = found.get().setting().mode();
        return own != null ? new StepMode(tenant, own, found.get().version(), StepMode.Source.DOOR, door)
                : tenantMode.atDoor(door);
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
        // A door with its own setting counts too (build order step 44): the safe reading for a step with no tenant.
        DoorRegistry registry = doors;
        if (registry != null) {
            strictest = IntentMode.stricter(strictest, registry.strictestOwn(linked));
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
     * A page of a tenant's history, newest (highest version) first: the newest entries, or those before {@code before}
     * (an entry of the same tenant; another tenant's entry gives an empty page).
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
            Long version = anchor.get().getToVersion();
            rows = version == null ? List.of() : history.findOlder(tenant, version, size);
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

    /**
     * An admin's change to their tenant's state. Refused unless the setting is still at {@code expectedVersion} (what
     * the admin read): a change made from an older reading never overwrites a newer one. The tenant's row is locked for
     * the change, the starting state is stored first when the tenant has none, and the stored row and the history entry
     * are written together or not at all. After it is stored, this gateway uses the new state from the next step, and an
     * audit record mirrors the change.
     *
     * @param adminSubject the admin's subject, from the verified sign-in
     * @param adminName    the admin's user name, from the same sign-in, for people reading the history
     * @param requestId    the request's id, kept with the history entry
     */
    public ChangeResult change(String tenant, IntentMode to, long expectedVersion, String reason, String adminSubject,
                               String adminName, String requestId) {
        String why = reason == null ? null : reason.strip();
        if (to == null || !validReason(why)) {
            return new InvalidReason();
        }
        if (tenant == null || tenant.isBlank() || issuerTenants == null
                || !issuerTenants.linkedTenants().contains(tenant)) {
            return new NotLinked();
        }
        String by = adminSubject == null || adminSubject.isBlank() ? SYSTEM : adminSubject;
        String request = requestId == null || requestId.isBlank() ? null : requestId;
        Outcome outcome;
        try {
            outcome = transactions.execute(status ->
                    changeStored(tenant, to, expectedVersion, why, by, adminName, request));
        } catch (RuntimeException e) {
            log.warn("Tenant {}'s intent state couldn't be changed ({}); nothing was written", tenant,
                    e.getClass().getSimpleName());
            return new Unavailable();
        }
        if (outcome == null) {
            return new Unavailable();
        }
        remember(tenant, outcome.latest(), outcome.kind() == Outcome.Kind.CHANGED);
        if (outcome.kind() == Outcome.Kind.CONFLICT) {
            return new Conflict(current(tenant));
        }
        if (outcome.kind() == Outcome.Kind.UNCHANGED) {
            return new Unchanged(current(tenant));
        }
        Entry now = outcome.latest();
        log.info("Tenant {}'s intent state changed from {} to {} (version {}) by {}", tenant, outcome.from().wire(),
                now.mode().wire(), now.version(), adminName != null && !adminName.isBlank() ? adminName : by);
        publish(new IntentModeChangedEvent(tenant, outcome.from(), now.mode(), now.version()));
        if (audit != null) {
            try {
                audit.auditIntentModeChanged(tenant, outcome.from().wire(), now.mode().wire(), now.version(), by,
                        adminName, why, request);
            } catch (RuntimeException e) {
                log.warn("Tenant {}'s intent state change couldn't be mirrored to the audit trail ({}); the state "
                        + "history has it", tenant, e.getClass().getSimpleName());
            }
        }
        return new Changed(current(tenant));
    }

    /** Inside the change's transaction: lock, check the version, write the row and the history entry. */
    private Outcome changeStored(String tenant, IntentMode to, long expectedVersion, String reason, String by,
                                 String byName, String requestId) {
        LocalDateTime at = now();
        storeStartingValue(tenant, at, requestId);
        IntentModeEntity row = modes.findForUpdate(tenant).orElseThrow(() ->
                new IllegalStateException("tenant " + tenant + " has no stored intent state after it was written"));
        Entry latest = history.findLatest(tenant).map(this::entry).orElse(null);
        long version = latest == null ? 0L : latest.version();
        IntentMode from = latest == null ? startingValue : latest.mode();
        if (version != expectedVersion) {
            return new Outcome(Outcome.Kind.CONFLICT, from, latest);
        }
        if (from == to) {
            return new Outcome(Outcome.Kind.UNCHANGED, from, latest);
        }
        long next = version + 1;
        row.setMode(to.name());
        row.setVersion(next);
        row.setUpdatedAt(at);
        row.setUpdatedBy(by);
        row.setReason(reason);
        modes.save(row);
        IntentModeChangeEntity change = history.save(IntentModeChangeEntity.builder()
                .id(UUID.randomUUID()).wsTenantName(tenant).kind("ADMIN").fromMode(from.name()).toMode(to.name())
                .toVersion(next).changedAt(at).changedBy(by).changedByName(byName).reason(reason)
                .requestId(requestId).build());
        return new Outcome(Outcome.Kind.CHANGED, from, entry(change));
    }

    /** Stores the starting state for a tenant that has no row yet, with its history entry; nothing otherwise. */
    private void storeStartingValue(String tenant, LocalDateTime at, String requestId) {
        if (modes.insertIfAbsent(tenant, startingValue.name(), at, SEED_REASON) == 1) {
            history.save(IntentModeChangeEntity.builder()
                    .id(UUID.randomUUID()).wsTenantName(tenant).kind("SEED").fromMode(null)
                    .toMode(startingValue.name()).toVersion(0L).changedAt(at).changedBy(SYSTEM)
                    .reason(SEED_REASON).requestId(requestId).build());
        }
    }

    /** In the refresh: the starting state stored for each tenant with a sign-in and nothing stored yet. */
    private void seedMissing(Snapshot known) {
        Set<String> linked = issuerTenants == null ? Set.of() : issuerTenants.linkedTenants();
        for (String tenant : linked) {
            if (tenant == null || tenant.isBlank() || known.byTenant().containsKey(tenant)) {
                continue;
            }
            try {
                transactions.executeWithoutResult(status -> storeStartingValue(tenant, now(), null));
            } catch (RuntimeException e) {
                Instant now = clock.instant();
                if (Duration.between(lastSeedWarn, now).compareTo(WARN_EVERY) >= 0) {
                    lastSeedWarn = now;
                    log.warn("The starting intent state couldn't be stored for tenant {} ({}); it keeps running in "
                            + "the starting state, and storing it is tried again", tenant, e.getClass().getSimpleName());
                }
            }
        }
    }

    /** What the gateway knows about a tenant, moved to a newer entry; a change made here also ends an outside flag. */
    private void remember(String tenant, Entry latest, boolean storedHere) {
        if (latest == null && !storedHere) {
            return;
        }
        while (true) {
            Snapshot current = snapshot.get();
            Entry known = current.byTenant().get(tenant);
            boolean newer = latest != null && (known == null || latest.version() > known.version());
            boolean clearsFlag = storedHere && current.outsideChange().contains(tenant);
            if (!newer && !clearsFlag) {
                return;
            }
            Map<String, Entry> byTenant = new HashMap<>(current.byTenant());
            if (newer) {
                byTenant.put(tenant, latest);
            }
            Set<String> outside = new HashSet<>(current.outsideChange());
            if (clearsFlag) {
                outside.remove(tenant);
            }
            Snapshot next = new Snapshot(Map.copyOf(byTenant), Set.copyOf(outside), current.refreshFailingSince());
            if (snapshot.compareAndSet(current, next)) {
                return;
            }
        }
    }

    private void publish(IntentModeChangedEvent event) {
        if (events == null) {
            return;
        }
        try {
            events.publishEvent(event);
        } catch (RuntimeException e) {
            log.warn("A listener failed on tenant {}'s intent state change ({}); the change is stored", event.tenant(),
                    e.getClass().getSimpleName());
        }
    }

    /** 10 to 500 characters after trimming, and no control characters other than line breaks and tabs. */
    static boolean validReason(String reason) {
        if (reason == null) {
            return false;
        }
        int length = reason.codePointCount(0, reason.length());
        if (length < REASON_MIN || length > REASON_MAX) {
            return false;
        }
        return reason.codePoints().noneMatch(c -> Character.isISOControl(c) && c != '\n' && c != '\r' && c != '\t');
    }

    /** Now, in UTC, to the microsecond the database keeps. */
    private LocalDateTime now() {
        return LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC).truncatedTo(ChronoUnit.MICROS);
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
