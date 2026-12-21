package com.ws.wsAgenticSecurityGateway.intent.door;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeChangedEvent;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributes;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * The ways into the gateway, per tenant (build order step 44). A door is a sign-in app people use to reach their agents,
 * known by its verified app id: the {@code azp} of the identity provider's signed sign-in. Each door has a name, whether
 * its sign-in may carry the person's own words (a front door where people type), the door whose app answers its
 * approvals, and its own intent setting: Off, Watch only, On, or the tenant's setting. So a customer switches intent on
 * one door at a time.
 *
 * <p>The console set in the gateway's settings ({@code ws.gateway.intent.front-door-azp}) is every tenant's default door:
 * it works from memory before it is stored, the refresh then stores it once, and it can't be removed, stop taking words
 * or send its approvals elsewhere.
 *
 * <p>Read from the database at startup (a failure stops the gateway) and every {@code ws.gateway.intent.mode-refresh-ms};
 * a step reads only memory. A door's latest history entry is what counts; a refresh never goes back to an older
 * version, and a stored row that disagrees with its history is flagged and recorded once. A change runs in one short
 * transaction that locks the tenant's doors, so changes to one tenant's doors happen one at a time and a change made
 * from an old reading is refused, not lost.
 */
@Slf4j
@Service
public class DoorRegistry implements SmartInitializingSingleton {

    static final String STARTUP_READ_FAILED =
            "The intent doors couldn't be read at startup, so the gateway can't tell which setting each door's steps run in";
    static final String KEYS_MISSING = "The intent door tables are missing a key they rely on";
    static final int MAX_PAGE = 100;
    static final int MAX_DOORS = 50;
    static final int NAME_MAX = 60;
    static final int REASON_MIN = 10;
    static final int REASON_MAX = 500;
    static final int CHANGE_TIMEOUT_SECONDS = 2;
    static final String SEED_REASON = "The gateway's default door, as its settings name it";
    /** The default door's name when the gateway's settings give none that fits (they name it "Agent console"). */
    static final String DEFAULT_NAME = "Default door";
    static final String SYSTEM = "system";
    static final String ACTIVE = "ACTIVE";
    static final String REMOVED = "REMOVED";
    /** The gateway's own token names the door of the request it was minted for (beside {@code run_id}). */
    public static final String DOOR_CLAIM = "ws_door";
    static final String TENANT_CLAIM = "ws_tenant";
    static final String HUMAN_DELEGATED = "HUMAN_DELEGATED";
    /** An app id: what the gateway accepts as a door's id, and the run filter's check on a door. */
    public static final Pattern CLIENT_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}");
    private static final Duration WARN_EVERY = Duration.ofMinutes(1);

    static final String BAD_REASON = "Give a reason of 10 to 500 characters.";
    static final String BAD_NAME = "Give the door a name of 1 to 60 characters.";
    static final String BAD_ZONE = "Give the time zone by its name, such as Europe/Paris or America/New_York, or UTC.";
    static final String BAD_NEWER = "Choose End earlier steps or One request at a time.";
    static final String NEWER_NEEDS_WORDS = "One request at a time is for a door where people type their requests.";
    static final String NAME_TAKEN = "Another door already has this name. Choose a different one.";
    static final String BAD_CLIENT = "An app id is letters, digits, dots, colons, dashes or underscores, up to 128 "
            + "characters.";
    static final String BAD_SETTING = "Choose Follow the tenant, Off, Watch only or On.";
    static final String BAD_CHANNEL = "Approvals go to a door where people type their requests: choose one of those, "
            + "or this door itself if it takes people's words.";
    static final String DEFAULT_FIXED = "The default door is where people type their requests, so it always takes "
            + "their words and answers its own approvals.";
    static final String DEFAULT_REMOVE = "The default door can't be removed.";
    static final String CHANNEL_IN_USE = "This door answers approvals for %s. Choose another approvals channel there "
            + "first.";
    static final String EXISTS = "This app is already a door. Change that door instead.";
    static final String TOO_MANY = "A tenant can have at most 50 doors.";
    static final String REMOVED_ALREADY = "This door was removed. Add it again to use it.";

    /**
     * A door as the gateway uses it.
     *
     * @param id               the door's id (the default door's is worked out from its tenant and app id)
     * @param approvalsChannel the app id of the door whose app answers this door's approvals; null when it has none
     * @param version          0 for the default door before it is stored and for its stored first entry; 1 for an
     *                         added door's first entry; one more for each change
     * @param stored           false for the default door before it is stored
     * @param timeZone         the time zone its dates and times are read in (build order step 61): an IANA name, or
     *                         UTC; null means UTC
     * @param newerMessage     what a new message does while an answer to an earlier one in the same conversation runs
     *                         (build order step 73): ONE_AT_A_TIME, or null for the default, END_EARLIER
     */
    public record Door(UUID id, String tenant, String clientId, String name, boolean takesWords,
                       String approvalsChannel, DoorSetting setting, boolean active, long version, Instant changedAt,
                       String changedBy, String changedByName, String reason, boolean stored, String timeZone,
                       NewerMessage newerMessage) {

        /** A door in UTC that ends earlier steps. */
        public Door(UUID id, String tenant, String clientId, String name, boolean takesWords, String approvalsChannel,
                    DoorSetting setting, boolean active, long version, Instant changedAt, String changedBy,
                    String changedByName, String reason, boolean stored) {
            this(id, tenant, clientId, name, takesWords, approvalsChannel, setting, active, version, changedAt,
                    changedBy, changedByName, reason, stored, null, null);
        }

        /** A door that ends earlier steps. */
        public Door(UUID id, String tenant, String clientId, String name, boolean takesWords, String approvalsChannel,
                    DoorSetting setting, boolean active, long version, Instant changedAt, String changedBy,
                    String changedByName, String reason, boolean stored, String timeZone) {
            this(id, tenant, clientId, name, takesWords, approvalsChannel, setting, active, version, changedAt,
                    changedBy, changedByName, reason, stored, timeZone, null);
        }

        public Door {
            newerMessage = newerMessage == NewerMessage.END_EARLIER ? null : newerMessage; // the default is kept as none
        }

        /** What a new message does while an answer runs: the default when the door has none of its own. */
        public NewerMessage newerMessageShown() {
            return newerMessage == null ? NewerMessage.END_EARLIER : newerMessage;
        }

        /** Who changed it, for people: the user name if known. */
        public String changedByShown() {
            return changedByName != null && !changedByName.isBlank() ? changedByName : changedBy;
        }

        /** The time zone its dates and times are read in: UTC when it has none, or its name is no longer known. */
        public java.time.ZoneId zone() {
            return zoneOrUtc(timeZone);
        }

        /** Its time zone's name, as people read it: UTC when it has none. */
        public String timeZoneShown() {
            return timeZone == null ? UTC : timeZone;
        }
    }

    /**
     * What an admin asks for: a new door, or a door's new name, words, approvals channel, setting, time zone and what a
     * new message does while an answer runs.
     *
     * @param timeZone     the door's time zone (an IANA name, or UTC); null keeps it as it is, and a blank one sets UTC
     * @param newerMessage "end-earlier" or "one-at-a-time" (build order step 73); null keeps it as it is, blank sets
     *                     the default (end earlier steps)
     */
    public record Edit(String clientId, String name, Boolean takesWords, String approvalsChannel, String setting,
                       String reason, String timeZone, String newerMessage) {

        /** An edit that keeps the time zone and what a new message does. */
        public Edit(String clientId, String name, Boolean takesWords, String approvalsChannel, String setting,
                    String reason) {
            this(clientId, name, takesWords, approvalsChannel, setting, reason, null, null);
        }

        /** An edit that keeps what a new message does. */
        public Edit(String clientId, String name, Boolean takesWords, String approvalsChannel, String setting,
                    String reason, String timeZone) {
            this(clientId, name, takesWords, approvalsChannel, setting, reason, timeZone, null);
        }
    }

    /**
     * One entry in a door's history, for the page.
     *
     * @param newerMessage what a new message does while an answer runs, after the change (build order step 73):
     *                     "end-earlier" or "one-at-a-time"
     */
    public record HistoryEntry(UUID id, String kind, List<String> changes, String name, boolean takesWords,
                               String approvalsChannel, String setting, String from, String status, long version,
                               Instant changedAt, String changedBy, String reason, String timeZone,
                               String newerMessage) {

        /** An entry in UTC that ends earlier steps. */
        public HistoryEntry(UUID id, String kind, List<String> changes, String name, boolean takesWords,
                            String approvalsChannel, String setting, String from, String status, long version,
                            Instant changedAt, String changedBy, String reason) {
            this(id, kind, changes, name, takesWords, approvalsChannel, setting, from, status, version, changedAt,
                    changedBy, reason, UTC);
        }

        /** An entry that ends earlier steps. */
        public HistoryEntry(UUID id, String kind, List<String> changes, String name, boolean takesWords,
                            String approvalsChannel, String setting, String from, String status, long version,
                            Instant changedAt, String changedBy, String reason, String timeZone) {
            this(id, kind, changes, name, takesWords, approvalsChannel, setting, from, status, version, changedAt,
                    changedBy, reason, timeZone, NewerMessage.END_EARLIER.wire());
        }
    }

    /** The name of the time zone a door has when it has none of its own. */
    public static final String UTC = "UTC";

    /**
     * A time zone an admin may give a door: an IANA region name the gateway knows (Europe/Paris, Asia/Kolkata), or UTC.
     * Fixed offsets aren't taken: a region keeps its daylight saving rules.
     */
    public static boolean validZone(String name) {
        if (name == null || name.isBlank() || name.length() > 64) {
            return false;
        }
        return UTC.equals(name) || (name.contains("/") && java.time.ZoneId.getAvailableZoneIds().contains(name));
    }

    /** A stored time zone, or UTC when there is none or its name is no longer known. */
    static java.time.ZoneId zoneOrUtc(String name) {
        if (name == null || UTC.equals(name)) {
            return ZoneOffset.UTC;
        }
        try {
            return java.time.ZoneId.of(name);
        } catch (RuntimeException e) {
            return ZoneOffset.UTC;
        }
    }

    /** How a change went. */
    public sealed interface Result permits Saved, Unchanged, Conflict, NotFound, NotLinked, Invalid, Refused,
            Unavailable {
    }

    /** Stored: the door now. */
    public record Saved(Door door) implements Result {
    }

    /** Nothing differs from the door as it is: nothing was written. */
    public record Unchanged(Door door) implements Result {
    }

    /** The door changed since the admin read it: nothing was written. */
    public record Conflict(Door current) implements Result {
    }

    public record NotFound() implements Result {
    }

    public record NotLinked() implements Result {
    }

    /** What was asked isn't a valid door: the message says what to fix. */
    public record Invalid(String message) implements Result {
    }

    /** Valid, but it would break another door or the default door: the message says why. */
    public record Refused(String message) implements Result {
    }

    public record Unavailable() implements Result {
    }

    /** The doors known, by id and by tenant and app id; which were changed outside the gateway. */
    record Snapshot(Map<UUID, Door> byId, Map<String, Map<String, Door>> index, Set<UUID> outsideChange,
                    Instant refreshFailingSince) {

        static final Snapshot EMPTY = of(Map.of(), Set.of(), null);

        static Snapshot of(Map<UUID, Door> byId, Set<UUID> outsideChange, Instant refreshFailingSince) {
            Map<String, Map<String, Door>> index = new HashMap<>();
            for (Door d : byId.values()) {
                index.computeIfAbsent(d.tenant(), t -> new HashMap<>()).put(d.clientId(), d);
            }
            Map<String, Map<String, Door>> frozen = new HashMap<>();
            index.forEach((t, m) -> frozen.put(t, Map.copyOf(m)));
            return new Snapshot(Map.copyOf(byId), Map.copyOf(frozen), Set.copyOf(outsideChange), refreshFailingSince);
        }

        Snapshot failingSince(Instant since) {
            return new Snapshot(byId, index, outsideChange, since);
        }
    }

    private final IntentDoorRepository doors;
    private final IntentDoorChangeRepository history;
    private final IssuerTenants issuerTenants;
    private final GatewayAuditService audit;
    private final TransactionOperations transactions;
    private final ApplicationEventPublisher events;
    private final Clock clock;
    private final String defaultClient;
    private final String defaultName;
    private final boolean seedWrites;
    private final AtomicReference<Snapshot> snapshot = new AtomicReference<>(Snapshot.EMPTY);
    private volatile Predicate<String> gatewayIssuer;
    private volatile Instant lastWarn = Instant.EPOCH;
    private volatile Instant lastSeedWarn = Instant.EPOCH;

    @Autowired
    public DoorRegistry(IntentProperties properties, IntentDoorRepository doors, IntentDoorChangeRepository history,
                        IssuerTenants issuerTenants, GatewayAuditService audit,
                        PlatformTransactionManager transactionManager, ApplicationEventPublisher events) {
        this(properties, doors, history, issuerTenants, audit, changeTransactions(transactionManager), events,
                Clock.systemUTC());
    }

    DoorRegistry(IntentProperties properties, IntentDoorRepository doors, IntentDoorChangeRepository history,
                 IssuerTenants issuerTenants, GatewayAuditService audit, TransactionOperations transactions,
                 ApplicationEventPublisher events, Clock clock) {
        this.doors = doors;
        this.history = history;
        this.issuerTenants = issuerTenants;
        this.audit = audit;
        this.transactions = transactions;
        this.events = events;
        this.clock = clock;
        this.defaultClient = blankToNull(properties.getFrontDoorAzp());
        String name = properties.getFrontDoorName() == null ? "" : properties.getFrontDoorName().strip();
        this.defaultName = validName(name) ? name : DEFAULT_NAME;
        this.seedWrites = properties.isModeSeedWrites() && properties.isBackgroundJobs();
        if (defaultClient != null && !CLIENT_ID.matcher(defaultClient).matches()) {
            throw new IllegalStateException("The default door's app id in the gateway's settings isn't valid: "
                    + BAD_CLIENT);
        }
        log.info("Intent doors: the default door is app '{}' ('{}')", defaultClient, defaultName);
    }

    /** One transaction per change, given up after {@link #CHANGE_TIMEOUT_SECONDS}. */
    private static TransactionOperations changeTransactions(PlatformTransactionManager transactionManager) {
        TransactionTemplate template = new TransactionTemplate(transactionManager);
        template.setTimeout(CHANGE_TIMEOUT_SECONDS);
        return template;
    }

    /** How the gateway's own tokens are told apart (their issuer): the door they name is the request's door. */
    @Autowired(required = false)
    public void setStsJwtDecoder(StsJwtDecoder sts) {
        this.gatewayIssuer = sts != null ? sts::handles : null;
    }

    void setGatewayIssuer(Predicate<String> gatewayIssuer) {
        this.gatewayIssuer = gatewayIssuer;
    }

    // ── Reading ─────────────────────────────────────────────────────────────────────────────────────────────

    /** The first read, before the gateway takes requests: a failure stops startup. */
    @Override
    public void afterSingletonsInstantiated() {
        long keys;
        Snapshot read;
        try {
            keys = doors.countDoorKeys();
            read = read(Snapshot.EMPTY);
        } catch (RuntimeException e) {
            throw new IllegalStateException(STARTUP_READ_FAILED, e);
        }
        if (keys != 2) {
            throw new IllegalStateException(KEYS_MISSING + " (found " + keys
                    + " of 2: uk_intent_door_tenant_client and uk_intent_door_change_version)");
        }
        snapshot.set(read);
        log.info("Intent doors loaded: {} stored door(s); every tenant's default door is app '{}'",
                read.byId().size(), defaultClient);
    }

    /** Read the doors again. A failure keeps the last doors read. */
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
                if (snapshot.compareAndSet(current, current.failingSince(now))) {
                    break;
                }
                current = snapshot.get();
            }
            if (Duration.between(lastWarn, now).compareTo(WARN_EVERY) >= 0) {
                lastWarn = now;
                log.warn("The intent doors couldn't be read again ({}); the last doors read stay in use",
                        e.getClass().getSimpleName());
            }
            return;
        }
        while (!snapshot.compareAndSet(current, read)) {
            current = snapshot.get();
            read = merge(current, read);
        }
        if (current.refreshFailingSince() != null) {
            log.info("The intent doors can be read again");
        }
    }

    /** The app id of every tenant's default door (the console), or null when none is set. */
    public String defaultClient() {
        return defaultClient;
    }

    /** Whether an app is the default door's. */
    public boolean isDefault(String clientId) {
        return clientId != null && clientId.equals(defaultClient);
    }

    /** A tenant's active door for an app: its stored door, or the default door before it is stored. */
    public Optional<Door> door(String tenant, String clientId) {
        return any(tenant, clientId).filter(Door::active);
    }

    /**
     * The name a door's sentences use for it (build order step 53): its display name, removed or not; empty for an app
     * that has no door, and for the default door while it has only the placeholder name.
     */
    public Optional<String> nameOf(String tenant, String clientId) {
        return any(tenant, clientId).map(Door::name).filter(n -> n != null && !n.isBlank() && !DEFAULT_NAME.equals(n));
    }

    /**
     * The time zone a door's dates and times are read in (build order step 61): its own, removed or not; UTC for an
     * app that has no door, and for a door with none.
     */
    public java.time.ZoneId zoneOf(String tenant, String clientId) {
        return any(tenant, clientId).map(Door::zone).orElse(ZoneOffset.UTC);
    }

    /**
     * What a new message at an app's door does while an answer to an earlier one in the same conversation runs (build
     * order step 73): its active door's own choice; the default, End earlier steps, for an app with no active door.
     */
    public NewerMessage newerMessageOf(String tenant, String clientId) {
        return door(tenant, clientId).map(Door::newerMessageShown).orElse(NewerMessage.END_EARLIER);
    }

    /** A tenant's door for an app, removed or not. */
    private Optional<Door> any(String tenant, String clientId) {
        if (tenant == null || tenant.isBlank() || clientId == null || clientId.isBlank()) {
            return Optional.empty();
        }
        Map<String, Door> forTenant = snapshot.get().index().get(tenant);
        Door stored = forTenant != null ? forTenant.get(clientId) : null;
        if (stored != null) {
            return Optional.of(stored);
        }
        return isDefault(clientId) ? Optional.of(implicitDefault(tenant)) : Optional.empty();
    }

    /** A tenant's door by id, removed or not (the default door also before it is stored). */
    public Optional<Door> byId(String tenant, UUID id) {
        if (tenant == null || tenant.isBlank() || id == null) {
            return Optional.empty();
        }
        Door d = snapshot.get().byId().get(id);
        if (d != null) {
            return tenant.equals(d.tenant()) ? Optional.of(d) : Optional.empty();
        }
        if (defaultClient != null && id.equals(defaultId(tenant))) {
            return Optional.of(implicitDefault(tenant));
        }
        return Optional.empty();
    }

    /** A tenant's active doors, the default door first, then by name. */
    public List<Door> doors(String tenant) {
        return all(tenant).stream().filter(Door::active).toList();
    }

    /** A tenant's removed doors, by name. */
    public List<Door> removed(String tenant) {
        return all(tenant).stream().filter(d -> !d.active()).toList();
    }

    private List<Door> all(String tenant) {
        if (tenant == null || tenant.isBlank()) {
            return List.of();
        }
        Map<String, Door> forTenant = new HashMap<>(snapshot.get().index().getOrDefault(tenant, Map.of()));
        if (defaultClient != null && !forTenant.containsKey(defaultClient)) {
            forTenant.put(defaultClient, implicitDefault(tenant));
        }
        List<Door> out = new ArrayList<>(forTenant.values());
        out.sort(Comparator.comparing((Door d) -> !isDefault(d.clientId()))
                .thenComparing(d -> d.name().toLowerCase(Locale.ROOT)).thenComparing(Door::clientId));
        return List.copyOf(out);
    }

    /** Whether an app's sign-in may carry the person's words in this tenant: an active door that takes words. */
    public boolean takesWords(String tenant, String clientId) {
        return door(tenant, clientId).map(Door::takesWords).orElse(false);
    }

    /** Whether an app answers approvals in this tenant: the approvals channel of at least one active door. */
    public boolean isChannel(String tenant, String clientId) {
        if (clientId == null) {
            return false;
        }
        return doors(tenant).stream().anyMatch(d -> clientId.equals(d.approvalsChannel()));
    }

    /**
     * Whether an app is one of the tenant's apps for people: a door where they type their requests, or an app that
     * answers a door's approvals. Only such an app may show a person their own requests, cards and stops.
     */
    public boolean personApp(String tenant, String clientId) {
        return takesWords(tenant, clientId) || isChannel(tenant, clientId);
    }

    /**
     * The app ids of the doors whose requests a person sees in this app: the doors whose approvals it answers, and the
     * app's own door when people type their requests there.
     */
    public List<String> shownAt(String tenant, String clientId) {
        if (clientId == null) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        if (takesWords(tenant, clientId)) {
            out.add(clientId);
        }
        for (String door : answeredBy(tenant, clientId)) {
            if (!out.contains(door)) {
                out.add(door);
            }
        }
        return List.copyOf(out);
    }

    /** The app ids of the tenant's active doors whose approvals this app answers. */
    public List<String> answeredBy(String tenant, String channel) {
        if (channel == null) {
            return List.of();
        }
        return doors(tenant).stream().filter(d -> channel.equals(d.approvalsChannel())).map(Door::clientId).toList();
    }

    /**
     * Whether an app answers the approvals of a request that came through a door: that door's approvals channel is
     * this app. A request whose door isn't an active door any more is answered where the default door's are.
     */
    public boolean answers(String tenant, String channel, String requestDoor) {
        if (channel == null) {
            return false;
        }
        String door = door(tenant, requestDoor).map(Door::clientId).orElse(defaultClient);
        return door(tenant, door).map(d -> channel.equals(d.approvalsChannel())).orElse(false);
    }

    /**
     * The door a step came through, worked out once when it starts: a person's own sign-in names its app ({@code azp});
     * the gateway's own token names the door it was minted for ({@link #DOOR_CLAIM}, same tenant only), so every
     * agent step of a person's request has the door the request came in through. Null when neither names an active
     * door of the step's tenant: the step follows the tenant's setting.
     */
    public String stepDoor(RequestAttributes attrs, String tenant) {
        if (attrs == null || tenant == null || tenant.isBlank()) {
            return null;
        }
        if (!(attrs.get(RequestAttributeKeys.RAW_JWT_CLAIMS) instanceof Map<?, ?> raw)) {
            return null;
        }
        String iss = str(attrs.get(RequestAttributeKeys.IDP_ISSUER));
        if (iss == null) {
            return null;
        }
        Predicate<String> ours = gatewayIssuer;
        String client;
        if (ours != null && ours.test(iss)) {
            if (!tenant.equals(raw.get(TENANT_CLAIM))) {
                return null;
            }
            client = str(raw.get(DOOR_CLAIM));
        } else {
            if (!HUMAN_DELEGATED.equals(attrs.get(RequestAttributeKeys.TOKEN_TYPE))) {
                return null;
            }
            client = str(raw.get("azp"));
        }
        return client != null && door(tenant, client).isPresent() ? client : null;
    }

    /** The door's own state when it has one; empty when it follows the tenant's setting or isn't an active door. */
    public Optional<Door> ownSetting(String tenant, String clientId) {
        return door(tenant, clientId).filter(d -> d.setting().mode() != null);
    }

    /** The strictest own setting of any active door in these tenants; null when none has its own. */
    public IntentMode strictestOwn(Set<String> tenants) {
        IntentMode strictest = null;
        for (Door d : snapshot.get().byId().values()) {
            if (d.active() && d.setting().mode() != null && tenants.contains(d.tenant())) {
                strictest = IntentMode.stricter(strictest, d.setting().mode());
            }
        }
        return strictest;
    }

    /** Whether a door's stored row disagrees with its history. */
    public boolean changedOutside(UUID id) {
        return id != null && snapshot.get().outsideChange().contains(id);
    }

    /** When the doors last failed to be read again; null while they can be. */
    public Instant refreshFailingSince() {
        return snapshot.get().refreshFailingSince();
    }

    /**
     * A page of a door's history, newest (highest version) first: the newest entries, or those before {@code before}
     * (an entry of the same door; another door's entry gives an empty page).
     */
    public List<HistoryEntry> history(String tenant, UUID id, int limit, UUID before) {
        if (byId(tenant, id).isEmpty()) {
            return List.of();
        }
        int size = Math.max(1, Math.min(limit, MAX_PAGE));
        List<IntentDoorChangeEntity> rows;
        if (before == null) {
            rows = history.findNewest(id, size);
        } else {
            Optional<IntentDoorChangeEntity> anchor = history.findById(before).filter(a -> id.equals(a.getDoorId()));
            if (anchor.isEmpty()) {
                return List.of();
            }
            rows = history.findOlder(id, anchor.get().getToVersion(), size);
        }
        List<HistoryEntry> out = new ArrayList<>(rows.size());
        for (IntentDoorChangeEntity r : rows) {
            out.add(new HistoryEntry(r.getId(), r.getKind(), changes(r.getChanges()), r.getDisplayName(),
                    Boolean.TRUE.equals(r.getTakesWords()), r.getApprovalsChannel(),
                    DoorSetting.parse(r.getToSetting()).map(DoorSetting::wire).orElse(r.getToSetting()),
                    r.getFromSetting() == null ? null
                            : DoorSetting.parse(r.getFromSetting()).map(DoorSetting::wire).orElse(r.getFromSetting()),
                    REMOVED.equals(r.getStatus()) ? "removed" : "active",
                    r.getToVersion() == null ? 0L : r.getToVersion(), instant(r.getChangedAt()),
                    r.getChangedByName() != null && !r.getChangedByName().isBlank()
                            ? r.getChangedByName() : r.getChangedBy(),
                    r.getReason(), r.getTimeZone() == null ? UTC : r.getTimeZone(),
                    NewerMessage.stored(r.getNewerMessage()).wire()));
        }
        return out;
    }

    // ── Changing ────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * An admin adds a door for a sign-in app, or brings back a removed one. Its setting may be given at once (a new
     * door can start in Watch only). Refused when the app is already an active door.
     */
    public Result add(String tenant, Edit edit, String adminSubject, String adminName, String requestId) {
        if (edit == null) {
            return new Invalid(BAD_SETTING);
        }
        String client = edit.clientId() == null ? null : edit.clientId().strip();
        if (client == null || !CLIENT_ID.matcher(client).matches()) {
            return new Invalid(BAD_CLIENT);
        }
        return write(tenant, adminSubject, adminName, requestId, edit.reason(), (state, at) -> {
            Door existing = state.byClient(client);
            if (existing != null && existing.active()) {
                return new Refused(EXISTS);
            }
            if (state.activeCount() >= MAX_DOORS) {
                return new Refused(TOO_MANY);
            }
            Door base = existing != null ? existing : new Door(newDoorId(tenant, client), tenant, client, null,
                    false, null, DoorSetting.FOLLOW, true, 0L, null, null, null, null, false);
            Planned planned = plan(state, base, edit, true);
            if (planned.result() != null) {
                return planned.result();
            }
            return state.store(base, planned.door(), existing != null ? "RESTORED" : "ADDED", planned.changes(), at);
        });
    }

    /** An admin changes a door: its name, whether it takes words, its approvals channel and its setting. */
    public Result change(String tenant, UUID id, long expectedVersion, Edit edit, String adminSubject,
                         String adminName, String requestId) {
        if (edit == null || id == null) {
            return new Invalid(BAD_SETTING);
        }
        return write(tenant, adminSubject, adminName, requestId, edit.reason(), (state, at) -> {
            Door current = state.byId(id);
            if (current == null) {
                return new NotFound();
            }
            if (current.version() != expectedVersion) {
                return new Conflict(current);
            }
            if (!current.active()) {
                return new Refused(REMOVED_ALREADY);
            }
            Planned planned = plan(state, current, edit, false);
            if (planned.result() != null) {
                return planned.result();
            }
            if (planned.changes().isEmpty()) {
                return new Unchanged(current);
            }
            return state.store(current, planned.door(), "CHANGED", planned.changes(), at);
        });
    }

    /** An admin removes a door: its app's sign-ins then follow the tenant's setting and can't carry words. */
    public Result remove(String tenant, UUID id, long expectedVersion, String reason, String adminSubject,
                         String adminName, String requestId) {
        if (id == null) {
            return new NotFound();
        }
        return write(tenant, adminSubject, adminName, requestId, reason, (state, at) -> {
            Door current = state.byId(id);
            if (current == null) {
                return new NotFound();
            }
            if (current.version() != expectedVersion) {
                return new Conflict(current);
            }
            if (!current.active()) {
                return new Unchanged(current);
            }
            if (isDefault(current.clientId())) {
                return new Refused(DEFAULT_REMOVE);
            }
            String users = state.answeredFor(current.clientId());
            if (users != null) {
                return new Refused(String.format(CHANNEL_IN_USE, users));
            }
            Door after = new Door(current.id(), tenant, current.clientId(), current.name(), current.takesWords(),
                    current.approvalsChannel(), current.setting(), false, 0L, null, null, null, null, true,
                    current.timeZone(), current.newerMessage());
            return state.store(current, after, "REMOVED", List.of(), at);
        });
    }

    /** What a change would make of a door, or why it can't. */
    private record Planned(Door door, List<String> changes, Result result) {
        static Planned refused(Result result) {
            return new Planned(null, List.of(), result);
        }
    }

    /** Checks an edit against the door and the tenant's other doors, and works out the door after it. */
    private Planned plan(TenantState state, Door current, Edit edit, boolean adding) {
        String name = edit.name() == null ? current.name() : edit.name().strip();
        if (name == null || !validName(name)) {
            return Planned.refused(new Invalid(BAD_NAME));
        }
        DoorSetting setting = current.setting();
        if (edit.setting() != null || adding) {
            Optional<DoorSetting> parsed = DoorSetting.parse(edit.setting() == null ? "follow" : edit.setting());
            if (parsed.isEmpty()) {
                return Planned.refused(new Invalid(BAD_SETTING));
            }
            setting = parsed.get();
        }
        String zone = current.timeZone();
        if (edit.timeZone() != null) {
            String z = edit.timeZone().strip();
            if (!z.isEmpty() && !validZone(z)) {
                return Planned.refused(new Invalid(BAD_ZONE));
            }
            zone = z.isEmpty() || UTC.equals(z) ? null : z;
        }
        NewerMessage newer = current.newerMessage();
        if (edit.newerMessage() != null) {
            String v = edit.newerMessage().strip();
            Optional<NewerMessage> parsed = v.isEmpty() ? Optional.of(NewerMessage.END_EARLIER) : NewerMessage.parse(v);
            if (parsed.isEmpty()) {
                return Planned.refused(new Invalid(BAD_NEWER));
            }
            newer = parsed.get() == NewerMessage.END_EARLIER ? null : parsed.get();
        }
        boolean words = edit.takesWords() != null ? edit.takesWords() : current.takesWords();
        if (newer == NewerMessage.ONE_AT_A_TIME && !words) {
            // Only a door where people type has messages to hold (build order step 73).
            return Planned.refused(new Invalid(NEWER_NEEDS_WORDS));
        }
        String channel = edit.approvalsChannel() != null ? blankToNull(edit.approvalsChannel().strip())
                : (adding ? null : current.approvalsChannel());
        boolean isDefaultDoor = isDefault(current.clientId());
        if (isDefaultDoor) {
            if (!words || (channel != null && !channel.equals(current.clientId()))) {
                return Planned.refused(new Refused(DEFAULT_FIXED));
            }
            channel = current.clientId();
        } else if (words && channel == null) {
            channel = current.clientId(); // a door that takes words answers its own approvals unless told otherwise
        }
        if (channel != null) {
            boolean self = channel.equals(current.clientId());
            Door target = self ? null : state.byClient(channel);
            boolean ok = self ? words : target != null && target.active() && target.takesWords();
            if (!ok) {
                return Planned.refused(new Invalid(BAD_CHANNEL));
            }
        }
        for (Door other : state.active()) {
            if (!other.id().equals(current.id()) && other.name().equalsIgnoreCase(name)) {
                return Planned.refused(new Invalid(NAME_TAKEN));
            }
        }
        if (!words && current.takesWords() && current.active()) {
            String users = state.answeredFor(current.clientId());
            if (users != null) {
                return Planned.refused(new Refused(String.format(CHANNEL_IN_USE, users)));
            }
        }
        List<String> changes = new ArrayList<>();
        if (adding || !Objects.equals(name, current.name())) {
            changes.add("name");
        }
        if (adding || words != current.takesWords()) {
            changes.add("words");
        }
        if (adding || !Objects.equals(channel, current.approvalsChannel())) {
            changes.add("channel");
        }
        if (adding || setting != current.setting()) {
            changes.add("setting");
        }
        if (adding ? zone != null : !Objects.equals(zone, current.timeZone())) {
            changes.add("time zone");
        }
        if (adding ? newer != null : newer != current.newerMessage()) {
            changes.add("new messages");
        }
        Door after = new Door(current.id(), current.tenant(), current.clientId(), name, words, channel, setting, true,
                0L, null, null, null, null, true, zone, newer);
        return new Planned(after, List.copyOf(changes), null);
    }

    /** A step of a change, inside its transaction, on the tenant's locked doors. */
    @FunctionalInterface
    private interface Step {
        Result apply(TenantState state, LocalDateTime at);
    }

    /**
     * Runs a change: the reason and the tenant are checked first; then, in one transaction, the default door is stored
     * when it isn't yet, every door of the tenant is locked (in one order, so two changes never wait on each other), the
     * doors are read from their history, and the step decides and writes. After it is stored, this gateway uses it
     * from the next step, an audit record mirrors it, and listeners hear of a setting change.
     */
    private Result write(String tenant, String adminSubject, String adminName, String requestId, String reason,
                         Step step) {
        String why = reason == null ? null : reason.strip();
        if (!validReason(why)) {
            return new Invalid(BAD_REASON);
        }
        if (tenant == null || tenant.isBlank() || issuerTenants == null
                || !issuerTenants.linkedTenants().contains(tenant)) {
            return new NotLinked();
        }
        String by = adminSubject == null || adminSubject.isBlank() ? SYSTEM : adminSubject;
        String request = requestId == null || requestId.isBlank() ? null : requestId;
        Result result;
        TenantState[] written = new TenantState[1];
        try {
            result = transactions.execute(status -> {
                doors.holdTenantChanges("intent-door:" + tenant); // one change of the tenant's doors at a time
                LocalDateTime at = now();
                storeDefault(tenant, at, request);
                TenantState state = lockTenant(tenant, by, adminName, why, request);
                written[0] = state;
                Result r = step.apply(state, at);
                if (!(r instanceof Saved)) {
                    status.setRollbackOnly(); // nothing of a change that wasn't made is kept
                }
                return r;
            });
        } catch (RuntimeException e) {
            log.warn("Tenant {}'s doors couldn't be changed ({}); nothing was written", tenant,
                    e.getClass().getSimpleName());
            return new Unavailable();
        }
        if (result == null) {
            return new Unavailable();
        }
        if (result instanceof Saved saved && written[0] != null) {
            TenantState state = written[0];
            remember(saved.door(), true);
            Door before = state.before();
            Door now = saved.door();
            log.info("Tenant {}'s door '{}' ({}) {} by {}: setting {}, version {}", tenant, now.name(), now.clientId(),
                    state.kind().toLowerCase(Locale.ROOT), adminName != null && !adminName.isBlank() ? adminName : by,
                    now.setting().wire(), now.version());
            if (state.changes().contains("setting") || state.kind().equals("REMOVED")
                    || state.kind().equals("RESTORED")) {
                publish(tenant, now, before);
            }
            if (audit != null) {
                try {
                    audit.auditIntentDoorChanged(tenant, now.clientId(), now.name(), state.kind(), state.changes(),
                            before != null && before.active() ? before.setting().wire() : null,
                            now.active() ? now.setting().wire() : null, now.version(), by, adminName, why, request);
                } catch (RuntimeException e) {
                    log.warn("Tenant {}'s door change couldn't be mirrored to the audit trail ({}); the door's "
                            + "history has it", tenant, e.getClass().getSimpleName());
                }
            }
        } else if (result instanceof Conflict || result instanceof Unchanged) {
            refreshQuietly();
        }
        return result;
    }

    /** The state of the doors as one change sees them, locked; writes the change. */
    private final class TenantState {
        private final String tenant;
        private final Map<UUID, IntentDoorEntity> rows;
        private final Map<UUID, Door> latest;
        private final String by;
        private final String byName;
        private final String reason;
        private final String requestId;
        private Door before;
        private String kind = "CHANGED";
        private List<String> changes = List.of();

        TenantState(String tenant, Map<UUID, IntentDoorEntity> rows, Map<UUID, Door> latest, String by,
                    String byName, String reason, String requestId) {
            this.tenant = tenant;
            this.rows = rows;
            this.latest = latest;
            this.by = by;
            this.byName = byName;
            this.reason = reason;
            this.requestId = requestId;
        }

        Door byId(UUID id) {
            return latest.get(id);
        }

        Door byClient(String client) {
            return latest.values().stream().filter(d -> d.clientId().equals(client)).findFirst().orElse(null);
        }

        List<Door> active() {
            return latest.values().stream().filter(Door::active).toList();
        }

        long activeCount() {
            return active().size();
        }

        /** The names of the other active doors whose approvals this app answers, or null when there are none. */
        String answeredFor(String client) {
            List<String> names = active().stream()
                    .filter(d -> !d.clientId().equals(client) && client.equals(d.approvalsChannel()))
                    .map(Door::name).sorted().toList();
            return names.isEmpty() ? null : String.join(", ", names);
        }

        Door before() {
            return before;
        }

        String kind() {
            return kind;
        }

        List<String> changes() {
            return changes;
        }

        /** Writes the door's row and its history entry: the next version. */
        Result store(Door current, Door after, String kind, List<String> changes, LocalDateTime at) {
            long next = current.stored() ? current.version() + 1 : 1L;
            IntentDoorEntity row = rows.get(current.id());
            if (row == null) {
                row = IntentDoorEntity.builder().id(current.id()).wsTenantName(tenant).clientId(current.clientId())
                        .build();
            }
            row.setDisplayName(after.name());
            row.setTakesWords(after.takesWords());
            row.setApprovalsChannel(after.approvalsChannel());
            row.setSetting(after.setting().name());
            row.setTimeZone(after.timeZone());
            row.setNewerMessage(stored(after.newerMessage()));
            row.setStatus(after.active() ? ACTIVE : REMOVED);
            row.setVersion(next);
            row.setUpdatedAt(at);
            row.setUpdatedBy(by);
            row.setReason(reason);
            doors.save(row);
            IntentDoorChangeEntity change = history.save(IntentDoorChangeEntity.builder()
                    .id(UUID.randomUUID()).doorId(current.id()).wsTenantName(tenant).clientId(current.clientId())
                    .kind(kind).changes(changes.isEmpty() ? null : String.join(",", changes))
                    .displayName(after.name()).takesWords(after.takesWords())
                    .approvalsChannel(after.approvalsChannel()).toSetting(after.setting().name())
                    .timeZone(after.timeZone()).newerMessage(stored(after.newerMessage()))
                    .fromSetting(current.stored() && current.active() ? current.setting().name() : null)
                    .status(after.active() ? ACTIVE : REMOVED).toVersion(next).changedAt(at).changedBy(by)
                    .changedByName(byName).reason(reason).requestId(requestId).build());
            this.before = current.stored() ? current : null;
            this.kind = kind;
            this.changes = changes;
            return new Saved(door(change));
        }
    }

    /** Stores a tenant's default door when it has no row for it yet, with its first history entry (version 0). */
    private void storeDefault(String tenant, LocalDateTime at, String requestId) {
        if (defaultClient == null) {
            return;
        }
        UUID id = defaultId(tenant);
        if (doors.insertDefaultIfAbsent(id, tenant, defaultClient, defaultName, at, SEED_REASON) == 1) {
            history.save(IntentDoorChangeEntity.builder()
                    .id(UUID.randomUUID()).doorId(id).wsTenantName(tenant).clientId(defaultClient).kind("SEED")
                    .changes(null).displayName(defaultName).takesWords(true).approvalsChannel(defaultClient)
                    .toSetting(DoorSetting.FOLLOW.name()).fromSetting(null).status(ACTIVE).toVersion(0L)
                    .changedAt(at).changedBy(SYSTEM).reason(SEED_REASON).requestId(requestId).build());
        }
    }

    /** Locks every door of the tenant (by id, one order) and reads each one's latest entry. */
    private TenantState lockTenant(String tenant, String by, String byName, String reason, String requestId) {
        Map<UUID, IntentDoorEntity> rows = new LinkedHashMap<>();
        for (IntentDoorEntity row : orEmpty(doors.findAllForUpdate(tenant))) {
            rows.put(row.getId(), row);
        }
        Map<UUID, Door> latest = new HashMap<>();
        for (IntentDoorChangeEntity row : orEmpty(history.findLatestPerDoorOf(tenant))) {
            latest.put(row.getDoorId(), door(row));
        }
        return new TenantState(tenant, rows, latest, by, byName, reason, requestId);
    }

    /** In the refresh: the default door stored for each tenant with a sign-in and none stored yet. */
    private void seedMissing(Snapshot known) {
        if (defaultClient == null) {
            return;
        }
        Set<String> linked = issuerTenants == null ? Set.of() : issuerTenants.linkedTenants();
        for (String tenant : linked) {
            if (tenant == null || tenant.isBlank()) {
                continue;
            }
            Map<String, Door> forTenant = known.index().get(tenant);
            if (forTenant != null && forTenant.containsKey(defaultClient)) {
                continue;
            }
            try {
                transactions.executeWithoutResult(status -> storeDefault(tenant, now(), null));
            } catch (RuntimeException e) {
                Instant now = clock.instant();
                if (Duration.between(lastSeedWarn, now).compareTo(WARN_EVERY) >= 0) {
                    lastSeedWarn = now;
                    log.warn("The default door couldn't be stored for tenant {} ({}); it keeps working from the "
                            + "gateway's settings, and storing it is tried again", tenant, e.getClass().getSimpleName());
                }
            }
        }
    }

    /** What the gateway knows about a door, moved to a newer entry; a change made here also ends an outside flag. */
    private void remember(Door latest, boolean storedHere) {
        while (true) {
            Snapshot current = snapshot.get();
            Door known = current.byId().get(latest.id());
            boolean newer = known == null || latest.version() > known.version();
            boolean clearsFlag = storedHere && current.outsideChange().contains(latest.id());
            if (!newer && !clearsFlag) {
                return;
            }
            Map<UUID, Door> byId = new HashMap<>(current.byId());
            if (newer) {
                byId.put(latest.id(), latest);
            }
            Set<UUID> outside = new HashSet<>(current.outsideChange());
            if (clearsFlag) {
                outside.remove(latest.id());
            }
            if (snapshot.compareAndSet(current, Snapshot.of(byId, outside, current.refreshFailingSince()))) {
                return;
            }
        }
    }

    private void refreshQuietly() {
        try {
            Snapshot current = snapshot.get();
            Snapshot read = read(current);
            while (!snapshot.compareAndSet(current, read)) {
                current = snapshot.get();
                read = merge(current, read);
            }
        } catch (RuntimeException e) {
            // the scheduled refresh tries again
        }
    }

    private void publish(String tenant, Door now, Door before) {
        if (events == null) {
            return;
        }
        IntentMode from = before != null && before.active() ? before.setting().mode() : null;
        IntentMode to = now.active() ? now.setting().mode() : null;
        try {
            events.publishEvent(new IntentModeChangedEvent(tenant, from, to, now.version(), now.clientId()));
        } catch (RuntimeException e) {
            log.warn("A listener failed on tenant {}'s door change ({}); the change is stored", tenant,
                    e.getClass().getSimpleName());
        }
    }

    /** The latest entries over what was known: never an older version; plus which doors were changed outside. */
    private Snapshot read(Snapshot previous) {
        Map<UUID, Door> byId = new HashMap<>(previous.byId());
        for (IntentDoorChangeEntity row : orEmpty(history.findLatestPerDoor())) {
            if (row == null || row.getDoorId() == null || row.getWsTenantName() == null || row.getClientId() == null) {
                continue;
            }
            Door entry = door(row);
            Door known = byId.get(row.getDoorId());
            if (known == null || entry.version() > known.version()) {
                byId.put(row.getDoorId(), entry);
            }
        }
        Map<UUID, IntentDoorEntity> stored = new HashMap<>();
        for (IntentDoorEntity row : orEmpty(doors.findAll())) {
            if (row != null && row.getId() != null) {
                stored.put(row.getId(), row);
            }
        }
        Set<UUID> outside = new HashSet<>();
        Set<UUID> ids = new HashSet<>(byId.keySet());
        ids.addAll(stored.keySet());
        for (UUID id : ids) {
            Door entry = byId.get(id);
            IntentDoorEntity row = stored.get(id);
            if (!agrees(entry, row)) {
                outside.add(id);
                if (!previous.outsideChange().contains(id)) {
                    reportOutsideChange(entry, row);
                }
            }
        }
        return Snapshot.of(byId, outside, null);
    }

    private static boolean agrees(Door entry, IntentDoorEntity row) {
        return entry != null && row != null && row.getVersion() != null && row.getVersion() == entry.version()
                && Objects.equals(row.getWsTenantName(), entry.tenant())
                && Objects.equals(row.getClientId(), entry.clientId())
                && Objects.equals(row.getDisplayName(), entry.name())
                && Boolean.TRUE.equals(row.getTakesWords()) == entry.takesWords()
                && Objects.equals(row.getApprovalsChannel(), entry.approvalsChannel())
                && DoorSetting.parse(row.getSetting()).orElse(null) == entry.setting()
                && Objects.equals(row.getTimeZone(), entry.timeZone())
                && newerOf(row.getNewerMessage()) == entry.newerMessage()
                && (ACTIVE.equals(row.getStatus()) == entry.active());
    }

    /** What a new message does, as a door row or entry keeps it: null for the default (build order step 73). */
    private static String stored(NewerMessage m) {
        return m == null || m == NewerMessage.END_EARLIER ? null : m.name();
    }

    /** A kept value as a door holds it: null for the default, and for a value no longer known. */
    private static NewerMessage newerOf(String kept) {
        NewerMessage m = NewerMessage.parse(kept).orElse(null);
        return m == NewerMessage.END_EARLIER ? null : m;
    }

    private static Snapshot merge(Snapshot newer, Snapshot read) {
        Map<UUID, Door> byId = new HashMap<>(read.byId());
        newer.byId().forEach((id, door) -> {
            Door other = byId.get(id);
            if (other == null || door.version() > other.version()) {
                byId.put(id, door);
            }
        });
        return Snapshot.of(byId, read.outsideChange(), read.refreshFailingSince());
    }

    private void reportOutsideChange(Door entry, IntentDoorEntity row) {
        String tenant = entry != null ? entry.tenant() : row != null ? row.getWsTenantName() : null;
        String client = entry != null ? entry.clientId() : row != null ? row.getClientId() : null;
        log.warn("Tenant {}'s stored door '{}' (v{}) disagrees with its history (v{}): it was changed outside the "
                        + "gateway; the history keeps deciding", tenant, client,
                row == null ? "-" : row.getVersion(), entry == null ? "-" : entry.version());
        if (audit != null) {
            try {
                audit.auditIntentDoorOutsideChange(tenant, client, entry == null ? -1L : entry.version(),
                        row == null ? null : row.getVersion());
            } catch (RuntimeException e) {
                log.warn("The outside change for a door of tenant {} couldn't be recorded ({})", tenant,
                        e.getClass().getSimpleName());
            }
        }
    }

    private Door door(IntentDoorChangeEntity row) {
        DoorSetting setting = DoorSetting.parse(row.getToSetting()).orElseGet(() -> {
            log.warn("A door of tenant {} names an unknown setting in its history; it is treated as On",
                    row.getWsTenantName());
            return DoorSetting.ON;
        });
        return new Door(row.getDoorId(), row.getWsTenantName(), row.getClientId(), row.getDisplayName(),
                Boolean.TRUE.equals(row.getTakesWords()), row.getApprovalsChannel(), setting,
                ACTIVE.equals(row.getStatus()), row.getToVersion() == null ? 0L : row.getToVersion(),
                instant(row.getChangedAt()), row.getChangedBy(), row.getChangedByName(), row.getReason(), true,
                row.getTimeZone(), newerOf(row.getNewerMessage()));
    }

    /** The default door of a tenant before it is stored: from the gateway's settings, following the tenant. */
    private Door implicitDefault(String tenant) {
        return new Door(defaultId(tenant), tenant, defaultClient, defaultName, true, defaultClient, DoorSetting.FOLLOW,
                true, 0L, null, null, null, null, false);
    }

    /** The default door's id: the same on every gateway, before and after it is stored. */
    UUID defaultId(String tenant) {
        return UUID.nameUUIDFromBytes(("intent-door\u0000" + tenant + "\u0000" + defaultClient)
                .getBytes(StandardCharsets.UTF_8));
    }

    private UUID newDoorId(String tenant, String client) {
        return isDefault(client) ? defaultId(tenant) : UUID.randomUUID();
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

    /** 1 to 60 characters, none of them control characters. */
    static boolean validName(String name) {
        if (name == null || name.isBlank()) {
            return false;
        }
        int length = name.codePointCount(0, name.length());
        return length <= NAME_MAX && name.codePoints().noneMatch(Character::isISOControl);
    }

    private static List<String> changes(String stored) {
        if (stored == null || stored.isBlank()) {
            return List.of();
        }
        return List.of(stored.split(","));
    }

    /** Now, in UTC, to the microsecond the database keeps. */
    private LocalDateTime now() {
        return LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC).truncatedTo(ChronoUnit.MICROS);
    }

    private static Instant instant(LocalDateTime utc) {
        return utc == null ? null : utc.toInstant(ZoneOffset.UTC);
    }

    private static String str(Object value) {
        return value instanceof String s && !s.isBlank() ? s : null;
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.strip();
    }

    private static <T> List<T> orEmpty(List<T> list) {
        return list == null ? List.of() : list;
    }
}
