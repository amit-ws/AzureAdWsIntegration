package com.ws.wsAgenticSecurityGateway.intent.door;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeChangedEvent;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributes;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.transaction.support.TransactionOperations;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The tenant's doors (build order step 44): the console set in the gateway's settings is every tenant's default door
 * and works before it is stored; an admin adds, changes, removes and brings back doors, each change one version on
 * from what the admin read, checked against the tenant's other doors, kept in the door's history and mirrored to the
 * audit trail; a step's door is the app of the person's own sign-in or the door the gateway sealed into its own token;
 * the history decides and a refresh never goes back.
 */
class DoorRegistryTest {

    private static final String CONSOLE = "agent-console";
    private static final String DIRECT = "mcp-client-stateful";
    private static final String PORTAL = "support-portal";
    private static final String ISSUER = "https://idp.example/realms/acme";
    private static final String GATEWAY = "https://gateway.example/sts";
    private static final String REASON = "Rolling intent out one door at a time";

    private IntentDoorRepository doors;
    private IntentDoorChangeRepository history;
    private IssuerTenants issuers;
    private GatewayAuditService audit;
    private final Map<UUID, IntentDoorEntity> rows = new LinkedHashMap<>();
    private final List<IntentDoorChangeEntity> entries = new ArrayList<>();
    private final List<Object> published = new ArrayList<>();
    private final ApplicationEventPublisher events = published::add;
    private final Clock clock = Clock.fixed(Instant.parse("2026-12-20T05:00:00.123456789Z"), ZoneOffset.UTC);
    private boolean seedWrites = false;

    @BeforeEach
    void setUp() {
        doors = mock(IntentDoorRepository.class);
        history = mock(IntentDoorChangeRepository.class);
        issuers = mock(IssuerTenants.class);
        audit = mock(GatewayAuditService.class);
        when(issuers.linkedTenants()).thenReturn(Set.of("acme", "beta"));
        when(doors.countDoorKeys()).thenReturn(2L);
        when(doors.findAll()).thenAnswer(call -> List.copyOf(rows.values()));
        when(doors.insertDefaultIfAbsent(any(), anyString(), anyString(), anyString(), any(), anyString()))
                .thenAnswer(call -> {
                    String tenant = call.getArgument(1);
                    String client = call.getArgument(2);
                    if (rows.values().stream().anyMatch(r -> r.getWsTenantName().equals(tenant)
                            && r.getClientId().equals(client))) {
                        return 0;
                    }
                    UUID id = call.getArgument(0);
                    rows.put(id, IntentDoorEntity.builder().id(id).wsTenantName(tenant).clientId(client)
                            .displayName(call.getArgument(3)).takesWords(true).approvalsChannel(client)
                            .setting("FOLLOW").status("ACTIVE").version(0L).updatedAt(call.getArgument(4))
                            .updatedBy("system").reason(call.getArgument(5)).build());
                    return 1;
                });
        when(doors.findAllForUpdate(anyString())).thenAnswer(call -> rows.values().stream()
                .filter(r -> r.getWsTenantName().equals(call.getArgument(0)))
                .sorted(Comparator.comparing(IntentDoorEntity::getId)).toList());
        when(doors.save(any(IntentDoorEntity.class))).thenAnswer(call -> {
            IntentDoorEntity row = call.getArgument(0);
            rows.put(row.getId(), row);
            return row;
        });
        when(history.save(any(IntentDoorChangeEntity.class))).thenAnswer(call -> {
            entries.add(call.getArgument(0));
            return call.getArgument(0);
        });
        when(history.findLatestPerDoor()).thenAnswer(call -> latestPerDoor(null));
        when(history.findLatestPerDoorOf(anyString())).thenAnswer(call -> latestPerDoor(call.getArgument(0)));
        when(history.findById(any())).thenAnswer(call -> entries.stream()
                .filter(e -> e.getId().equals(call.getArgument(0))).findFirst());
        when(history.findNewest(any(), anyInt())).thenAnswer(call -> entries.stream()
                .filter(e -> e.getDoorId().equals(call.getArgument(0)))
                .sorted(Comparator.comparing(IntentDoorChangeEntity::getToVersion).reversed())
                .limit((int) call.getArgument(1)).toList());
        when(history.findOlder(any(), anyLong(), anyInt())).thenAnswer(call -> entries.stream()
                .filter(e -> e.getDoorId().equals(call.getArgument(0))
                        && e.getToVersion() < (long) call.getArgument(1))
                .sorted(Comparator.comparing(IntentDoorChangeEntity::getToVersion).reversed())
                .limit((int) call.getArgument(2)).toList());
    }

    private List<IntentDoorChangeEntity> latestPerDoor(String tenant) {
        Map<UUID, IntentDoorChangeEntity> latest = new HashMap<>();
        for (IntentDoorChangeEntity e : entries) {
            if (tenant != null && !tenant.equals(e.getWsTenantName())) {
                continue;
            }
            IntentDoorChangeEntity known = latest.get(e.getDoorId());
            if (known == null || e.getToVersion() > known.getToVersion()) {
                latest.put(e.getDoorId(), e);
            }
        }
        return List.copyOf(latest.values());
    }

    private DoorRegistry registry() {
        IntentProperties p = new IntentProperties();
        p.setFrontDoorName("Agent console"); // as the deployment settings name it (application.yml)
        p.setModeSeedWrites(seedWrites);
        p.setBackgroundJobs(true);
        DoorRegistry r = new DoorRegistry(p, doors, history, issuers, audit,
                TransactionOperations.withoutTransaction(), events, clock);
        r.setGatewayIssuer(GATEWAY::equals);
        return r;
    }

    private DoorRegistry started() {
        DoorRegistry r = registry();
        r.afterSingletonsInstantiated();
        return r;
    }

    /** A person's own sign-in through an app. */
    private static RequestAttributes signIn(String app) {
        Map<String, Object> attrs = new HashMap<>();
        attrs.put(RequestAttributeKeys.IDP_ISSUER, ISSUER);
        attrs.put(RequestAttributeKeys.TOKEN_TYPE, "HUMAN_DELEGATED");
        attrs.put(RequestAttributeKeys.RAW_JWT_CLAIMS, Map.of("azp", app, "sub", "person-1"));
        return attrs::get;
    }

    /** The gateway's own token for an agent's step, sealed with the door the request came through. */
    private static RequestAttributes gatewayToken(String tenant, String door) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("ws_tenant", tenant);
        if (door != null) {
            claims.put("ws_door", door);
        }
        claims.put("azp", "advisor");
        Map<String, Object> attrs = new HashMap<>();
        attrs.put(RequestAttributeKeys.IDP_ISSUER, GATEWAY);
        attrs.put(RequestAttributeKeys.TOKEN_TYPE, "AGENT_DELEGATED");
        attrs.put(RequestAttributeKeys.RAW_JWT_CLAIMS, claims);
        return attrs::get;
    }

    private static DoorRegistry.Edit edit(String app, String name, Boolean words, String channel, String setting) {
        return new DoorRegistry.Edit(app, name, words, channel, setting, REASON);
    }

    private DoorRegistry.Door saved(DoorRegistry.Result result) {
        assertThat(result).isInstanceOf(DoorRegistry.Saved.class);
        return ((DoorRegistry.Saved) result).door();
    }

    /** Adds the direct tool calls door: no words, its approvals answered in the console. */
    private DoorRegistry.Door addDirect(DoorRegistry r, String setting) {
        return saved(r.add("acme", edit(DIRECT, "Direct tool calls", false, CONSOLE, setting), "sub-admin",
                "gw-admin", "req-1"));
    }

    // ── The default door ────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("the default door's name comes from the settings; with none, or one that doesn't fit, it is 'Default "
            + "door'; an app id that isn't valid stops startup")
    void defaultDoorName() {
        for (String name : new String[]{null, "", "   ", "x".repeat(61)}) {
            IntentProperties p = new IntentProperties();
            p.setFrontDoorName(name);
            DoorRegistry r = new DoorRegistry(p, doors, history, issuers, audit,
                    TransactionOperations.withoutTransaction(), events, clock);
            assertThat(r.door("acme", CONSOLE).orElseThrow().name()).as(String.valueOf(name))
                    .isEqualTo(DoorRegistry.DEFAULT_NAME);
        }
        IntentProperties bad = new IntentProperties();
        bad.setFrontDoorAzp("not an app id");
        assertThatThrownBy(() -> new DoorRegistry(bad, doors, history, issuers, audit,
                TransactionOperations.withoutTransaction(), events, clock))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("isn't valid");
    }

    @Test
    @DisplayName("the default door accepts today's console sign-in before anything is stored")
    void defaultDoorAcceptsTodaysConsole() {
        DoorRegistry r = started();
        DoorRegistry.Door d = r.door("acme", CONSOLE).orElseThrow();
        assertThat(d.name()).isEqualTo("Agent console");
        assertThat(d.takesWords()).isTrue();
        assertThat(d.approvalsChannel()).isEqualTo(CONSOLE);
        assertThat(d.setting()).isEqualTo(DoorSetting.FOLLOW);
        assertThat(d.version()).isZero();
        assertThat(d.stored()).isFalse();
        assertThat(r.takesWords("acme", CONSOLE)).isTrue();
        assertThat(r.isChannel("acme", CONSOLE)).isTrue();
        assertThat(r.personApp("acme", CONSOLE)).isTrue();
        assertThat(r.shownAt("acme", CONSOLE)).containsExactly(CONSOLE);
        assertThat(r.stepDoor(signIn(CONSOLE), "acme")).isEqualTo(CONSOLE);
        assertThat(r.byId("acme", d.id())).contains(d);
        assertThat(r.byId("beta", d.id())).isEmpty(); // each tenant's default door has its own id
        assertThat(r.doors("acme")).containsExactly(d);
        assertThat(r.ownSetting("acme", CONSOLE)).isEmpty(); // it follows the tenant
        // any other app is no door until an admin sets it up
        assertThat(r.door("acme", DIRECT)).isEmpty();
        assertThat(r.takesWords("acme", DIRECT)).isFalse();
        assertThat(r.personApp("acme", DIRECT)).isFalse();
        assertThat(r.stepDoor(signIn(DIRECT), "acme")).isNull();
    }

    @Test
    @DisplayName("the refresh stores each tenant's default door once, as version 0, when seeding is on")
    void refreshSeedsDefaultDoor() {
        seedWrites = true;
        DoorRegistry r = started();
        r.refresh();
        r.refresh();
        assertThat(entries).extracting(IntentDoorChangeEntity::getKind).containsExactly("SEED", "SEED");
        assertThat(entries).extracting(IntentDoorChangeEntity::getToVersion).containsOnly(0L);
        assertThat(entries).extracting(IntentDoorChangeEntity::getWsTenantName)
                .containsExactlyInAnyOrder("acme", "beta");
        DoorRegistry.Door d = r.door("acme", CONSOLE).orElseThrow();
        assertThat(d.stored()).isTrue();
        assertThat(d.version()).isZero();
        assertThat(d.id()).isEqualTo(r.defaultId("acme")); // the same id it had from memory
        assertThat(r.changedOutside(d.id())).isFalse();
        verify(audit, never()).auditIntentDoorOutsideChange(any(), any(), anyLong(), any());
    }

    @Test
    @DisplayName("without seeding the refresh stores nothing, and the default door still works")
    void noSeedingNoWrites() {
        DoorRegistry r = started();
        r.refresh();
        assertThat(entries).isEmpty();
        assertThat(rows).isEmpty();
        assertThat(r.takesWords("acme", CONSOLE)).isTrue();
    }

    // ── Adding, changing, removing ──────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("an admin adds a door: version 1, stored with its history, audited and announced")
    void addDoor() {
        DoorRegistry r = started();
        DoorRegistry.Door d = addDirect(r, "on");
        assertThat(d.version()).isEqualTo(1L);
        assertThat(d.name()).isEqualTo("Direct tool calls");
        assertThat(d.takesWords()).isFalse();
        assertThat(d.approvalsChannel()).isEqualTo(CONSOLE);
        assertThat(d.setting()).isEqualTo(DoorSetting.ON);
        // the default door was stored first, so the new door's channel is a stored door
        assertThat(entries).extracting(IntentDoorChangeEntity::getKind).containsExactly("SEED", "ADDED");
        IntentDoorChangeEntity added = entries.get(1);
        assertThat(added.getChanges()).isEqualTo("name,words,channel,setting");
        assertThat(added.getChangedBy()).isEqualTo("sub-admin");
        assertThat(added.getChangedByName()).isEqualTo("gw-admin");
        assertThat(added.getRequestId()).isEqualTo("req-1");
        assertThat(rows.get(d.id()).getVersion()).isEqualTo(1L);
        // this gateway uses it from the next step
        assertThat(r.door("acme", DIRECT)).contains(d);
        assertThat(r.ownSetting("acme", DIRECT)).contains(d);
        assertThat(r.isChannel("acme", DIRECT)).isFalse();
        assertThat(r.answeredBy("acme", CONSOLE)).containsExactlyInAnyOrder(CONSOLE, DIRECT);
        assertThat(r.shownAt("acme", CONSOLE)).containsExactly(CONSOLE, DIRECT);
        verify(audit).auditIntentDoorChanged(eq("acme"), eq(DIRECT), eq("Direct tool calls"), eq("ADDED"),
                eq(List.of("name", "words", "channel", "setting")), isNull(), eq("on"), eq(1L), eq("sub-admin"),
                eq("gw-admin"), eq(REASON), eq("req-1"));
        assertThat(published).containsExactly(new IntentModeChangedEvent("acme", null, IntentMode.ON, 1L, DIRECT));
        // another tenant's doors are untouched
        assertThat(r.door("beta", DIRECT)).isEmpty();
    }

    @Test
    @DisplayName("Watch only on one door leaves another door on its own On")
    void watchOnOneDoorLeavesAnother() {
        DoorRegistry r = started();
        addDirect(r, "on");
        DoorRegistry.Door console = r.door("acme", CONSOLE).orElseThrow();
        DoorRegistry.Door watched = saved(r.change("acme", console.id(), console.version(),
                edit(null, null, null, null, "watch"), "sub-admin", "gw-admin", "req-2"));
        assertThat(watched.setting()).isEqualTo(DoorSetting.WATCH);
        assertThat(watched.version()).isEqualTo(1L);
        assertThat(r.ownSetting("acme", CONSOLE).map(d -> d.setting().mode())).contains(IntentMode.WATCH);
        assertThat(r.ownSetting("acme", DIRECT).map(d -> d.setting().mode())).contains(IntentMode.ON);
        // the strictest own setting stays On while any door has its own On
        assertThat(r.strictestOwn(Set.of("acme"))).isEqualTo(IntentMode.ON);
        // the lowering is announced and audited as a change of setting from following to Watch only
        verify(audit).auditIntentDoorChanged(eq("acme"), eq(CONSOLE), eq("Agent console"), eq("CHANGED"),
                eq(List.of("setting")), eq("follow"), eq("watch"), eq(1L), any(), any(), any(), any());
        // back to following the tenant
        DoorRegistry.Door back = saved(r.change("acme", console.id(), 1L, edit(null, null, null, null, "follow"),
                "sub-admin", "gw-admin", "req-3"));
        assertThat(back.version()).isEqualTo(2L);
        assertThat(r.ownSetting("acme", CONSOLE)).isEmpty();
    }

    @Test
    @DisplayName("a change made from an old reading is refused and nothing is written")
    void staleChange() {
        DoorRegistry r = started();
        DoorRegistry.Door d = addDirect(r, "on");
        int before = entries.size();
        DoorRegistry.Result result = r.change("acme", d.id(), 0L, edit(null, null, null, null, "off"), "s", "n",
                null);
        assertThat(result).isInstanceOf(DoorRegistry.Conflict.class);
        assertThat(((DoorRegistry.Conflict) result).current().version()).isEqualTo(1L);
        assertThat(entries).hasSize(before);
    }

    @Test
    @DisplayName("a change that changes nothing writes nothing")
    void unchanged() {
        DoorRegistry r = started();
        DoorRegistry.Door d = addDirect(r, "on");
        int before = entries.size();
        assertThat(r.change("acme", d.id(), 1L, edit(null, "Direct tool calls", false, CONSOLE, "on"), "s", "n",
                null)).isInstanceOf(DoorRegistry.Unchanged.class);
        assertThat(entries).hasSize(before);
    }

    @Test
    @DisplayName("bad values are refused with a plain message, and nothing is written")
    void invalidValues() {
        DoorRegistry r = started();
        assertThat(r.add("acme", edit("bad app id!", "X", false, null, "on"), "s", "n", null))
                .isEqualTo(new DoorRegistry.Invalid(DoorRegistry.BAD_CLIENT));
        assertThat(r.add("acme", edit(DIRECT, " ", false, null, "on"), "s", "n", null))
                .isEqualTo(new DoorRegistry.Invalid(DoorRegistry.BAD_NAME));
        assertThat(r.add("acme", edit(DIRECT, "x".repeat(61), false, null, "on"), "s", "n", null))
                .isEqualTo(new DoorRegistry.Invalid(DoorRegistry.BAD_NAME));
        assertThat(r.add("acme", edit(DIRECT, "Direct", false, null, "sometimes"), "s", "n", null))
                .isEqualTo(new DoorRegistry.Invalid(DoorRegistry.BAD_SETTING));
        assertThat(r.add("acme", new DoorRegistry.Edit(DIRECT, "Direct", false, null, "on", "too short"), "s", "n",
                null)).isEqualTo(new DoorRegistry.Invalid(DoorRegistry.BAD_REASON));
        // a name another door has, in any case
        assertThat(r.add("acme", edit(DIRECT, "agent CONSOLE", false, null, "on"), "s", "n", null))
                .isEqualTo(new DoorRegistry.Invalid(DoorRegistry.NAME_TAKEN));
        // approvals must go to a door that takes people's words
        assertThat(r.add("acme", edit(DIRECT, "Direct", false, PORTAL, "on"), "s", "n", null))
                .isEqualTo(new DoorRegistry.Invalid(DoorRegistry.BAD_CHANNEL));
        assertThat(r.add("acme", edit(DIRECT, "Direct", false, DIRECT, "on"), "s", "n", null))
                .isEqualTo(new DoorRegistry.Invalid(DoorRegistry.BAD_CHANNEL));
        // a tenant with no sign-in
        assertThat(r.add("gamma", edit(DIRECT, "Direct", false, null, "on"), "s", "n", null))
                .isInstanceOf(DoorRegistry.NotLinked.class);
        assertThat(entries).extracting(IntentDoorChangeEntity::getKind).doesNotContain("ADDED", "CHANGED");
        verify(audit, never()).auditIntentDoorChanged(any(), any(), any(), any(), any(), any(), any(), anyLong(),
                any(), any(), any(), any());
    }

    @Test
    @DisplayName("the default door always takes words, answers its own approvals and can't be removed")
    void defaultDoorFixed() {
        DoorRegistry r = started();
        DoorRegistry.Door d = r.door("acme", CONSOLE).orElseThrow();
        assertThat(r.change("acme", d.id(), 0L, edit(null, null, false, null, null), "s", "n", null))
                .isEqualTo(new DoorRegistry.Refused(DoorRegistry.DEFAULT_FIXED));
        addDirect(r, "on");
        assertThat(r.change("acme", d.id(), 0L, edit(null, null, null, DIRECT, null), "s", "n", null))
                .isEqualTo(new DoorRegistry.Refused(DoorRegistry.DEFAULT_FIXED));
        assertThat(r.remove("acme", d.id(), 0L, REASON, "s", "n", null))
                .isEqualTo(new DoorRegistry.Refused(DoorRegistry.DEFAULT_REMOVE));
        // its name may change
        DoorRegistry.Door renamed = saved(r.change("acme", d.id(), 0L, edit(null, "Engineering Copilot", null, null,
                null), "s", "n", null));
        assertThat(renamed.name()).isEqualTo("Engineering Copilot");
        assertThat(renamed.approvalsChannel()).isEqualTo(CONSOLE);
    }

    @Test
    @DisplayName("a door another door sends its approvals to can't be removed or stop taking words")
    void channelInUse() {
        DoorRegistry r = started();
        DoorRegistry.Door portal = saved(r.add("acme", edit(PORTAL, "Support portal", true, null, "on"), "s", "n",
                null));
        assertThat(portal.approvalsChannel()).isEqualTo(PORTAL); // a door taking words answers its own approvals
        saved(r.add("acme", edit(DIRECT, "Direct tool calls", false, PORTAL, "on"), "s", "n", null));
        String inUse = String.format(DoorRegistry.CHANNEL_IN_USE, "Direct tool calls");
        assertThat(r.remove("acme", portal.id(), 1L, REASON, "s", "n", null))
                .isEqualTo(new DoorRegistry.Refused(inUse));
        assertThat(r.change("acme", portal.id(), 1L, edit(null, null, false, "", null), "s", "n", null))
                .isEqualTo(new DoorRegistry.Refused(inUse));
    }

    @Test
    @DisplayName("an app that is already a door can't be added again; a removed one is brought back")
    void removeAndRestore() {
        DoorRegistry r = started();
        DoorRegistry.Door d = addDirect(r, "watch");
        assertThat(r.add("acme", edit(DIRECT, "Again", false, CONSOLE, "on"), "s", "n", null))
                .isEqualTo(new DoorRegistry.Refused(DoorRegistry.EXISTS));
        DoorRegistry.Door gone = saved(r.remove("acme", d.id(), 1L, REASON, "s", "n", null));
        assertThat(gone.active()).isFalse();
        assertThat(gone.version()).isEqualTo(2L);
        assertThat(r.door("acme", DIRECT)).isEmpty();
        assertThat(r.removed("acme")).extracting(DoorRegistry.Door::clientId).containsExactly(DIRECT);
        assertThat(r.stepDoor(signIn(DIRECT), "acme")).isNull();
        assertThat(r.answeredBy("acme", CONSOLE)).containsExactly(CONSOLE);
        // removing turns its own Watch only into following the tenant: recorded as a change that may lower checks
        verify(audit).auditIntentDoorChanged(eq("acme"), eq(DIRECT), any(), eq("REMOVED"), eq(List.of()),
                eq("watch"), isNull(), eq(2L), any(), any(), any(), any());
        // a removed door can't be changed, only brought back
        assertThat(r.change("acme", d.id(), 2L, edit(null, null, null, null, "on"), "s", "n", null))
                .isEqualTo(new DoorRegistry.Refused(DoorRegistry.REMOVED_ALREADY));
        DoorRegistry.Door back = saved(r.add("acme", edit(DIRECT, null, null, CONSOLE, "on"), "s", "n", null));
        assertThat(back.id()).isEqualTo(d.id());
        assertThat(back.version()).isEqualTo(3L);
        assertThat(back.name()).isEqualTo("Direct tool calls"); // its name kept
        assertThat(back.active()).isTrue();
        assertThat(entries).extracting(IntentDoorChangeEntity::getKind)
                .containsExactly("SEED", "ADDED", "REMOVED", "RESTORED");
    }

    @Test
    @DisplayName("a door's sentences use its display name (build order step 53): kept once it is removed; none for an "
            + "app that is no door, another tenant's door, or the default door's placeholder name")
    void nameOf() {
        DoorRegistry r = started();
        assertThat(r.nameOf("acme", CONSOLE)).contains("Agent console");
        DoorRegistry.Door d = addDirect(r, "watch");
        assertThat(r.nameOf("acme", DIRECT)).contains("Direct tool calls");
        saved(r.remove("acme", d.id(), 1L, REASON, "s", "n", null));
        assertThat(r.nameOf("acme", DIRECT)).as("its old records still name it").contains("Direct tool calls");
        assertThat(r.nameOf("acme", PORTAL)).isEmpty();
        assertThat(r.nameOf("beta", DIRECT)).as("another tenant's").isEmpty();
        assertThat(r.nameOf(null, CONSOLE)).isEmpty();
        assertThat(r.nameOf("acme", null)).isEmpty();
        assertThat(r.nameOf("acme", " ")).isEmpty();

        IntentProperties unnamed = new IntentProperties();
        unnamed.setFrontDoorName(null);
        DoorRegistry placeholder = new DoorRegistry(unnamed, doors, history, issuers, audit,
                TransactionOperations.withoutTransaction(), events, clock);
        assertThat(placeholder.door("acme", CONSOLE).orElseThrow().name()).isEqualTo(DoorRegistry.DEFAULT_NAME);
        assertThat(placeholder.nameOf("acme", CONSOLE)).as("the placeholder isn't a name to show").isEmpty();
    }

    @Test
    @DisplayName("a tenant can have at most 50 doors")
    void tooMany() {
        DoorRegistry r = started();
        for (int i = 1; i < DoorRegistry.MAX_DOORS; i++) {
            saved(r.add("acme", edit("app-" + i, "App " + i, false, CONSOLE, "follow"), "s", "n", null));
        }
        assertThat(r.doors("acme")).hasSize(DoorRegistry.MAX_DOORS);
        assertThat(r.add("acme", edit("app-x", "App x", false, CONSOLE, "on"), "s", "n", null))
                .isEqualTo(new DoorRegistry.Refused(DoorRegistry.TOO_MANY));
    }

    @Test
    @DisplayName("a change that can't be stored is reported as unavailable and nothing is used")
    void unavailable() {
        DoorRegistry r = started();
        when(doors.findAllForUpdate(anyString())).thenThrow(new QueryTimeoutException("lock wait"));
        assertThat(r.add("acme", edit(DIRECT, "Direct", false, CONSOLE, "on"), "s", "n", null))
                .isInstanceOf(DoorRegistry.Unavailable.class);
        assertThat(r.door("acme", DIRECT)).isEmpty();
    }

    // ── A step's door ───────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("an agent's step carries the door sealed into the gateway's token, in its own tenant only")
    void stepDoorFromGatewayToken() {
        DoorRegistry r = started();
        addDirect(r, "on");
        assertThat(r.stepDoor(gatewayToken("acme", CONSOLE), "acme")).isEqualTo(CONSOLE);
        assertThat(r.stepDoor(gatewayToken("acme", DIRECT), "acme")).isEqualTo(DIRECT);
        assertThat(r.stepDoor(gatewayToken("beta", CONSOLE), "acme")).isNull(); // another tenant's token
        assertThat(r.stepDoor(gatewayToken("acme", null), "acme")).isNull();
        assertThat(r.stepDoor(gatewayToken("acme", PORTAL), "acme")).isNull(); // not a door
        // a gateway token's own app (the agent) is never its door
        assertThat(r.stepDoor(gatewayToken("acme", null), "acme")).isNull();
        // only a person's own sign-in names its app as the door
        Map<String, Object> attrs = new HashMap<>();
        attrs.put(RequestAttributeKeys.IDP_ISSUER, ISSUER);
        attrs.put(RequestAttributeKeys.TOKEN_TYPE, "SERVICE_ACCOUNT");
        attrs.put(RequestAttributeKeys.RAW_JWT_CLAIMS, Map.of("azp", CONSOLE));
        assertThat(r.stepDoor(attrs::get, "acme")).isNull();
        assertThat(r.stepDoor(signIn(CONSOLE), null)).isNull();
        assertThat(r.stepDoor(RequestAttributes.EMPTY, "acme")).isNull();
    }

    @Test
    @DisplayName("an approvals app answers the cards of the doors that send their approvals to it")
    void answers() {
        DoorRegistry r = started();
        saved(r.add("acme", edit(PORTAL, "Support portal", true, null, "on"), "s", "n", null));
        addDirect(r, "on");
        assertThat(r.answers("acme", CONSOLE, CONSOLE)).isTrue();
        assertThat(r.answers("acme", CONSOLE, DIRECT)).isTrue();
        assertThat(r.answers("acme", CONSOLE, PORTAL)).isFalse();
        assertThat(r.answers("acme", PORTAL, PORTAL)).isTrue();
        assertThat(r.answers("acme", PORTAL, CONSOLE)).isFalse();
        // a request from an app that is no longer a door is answered where the default door's are
        assertThat(r.answers("acme", CONSOLE, "old-app")).isTrue();
        assertThat(r.answers("acme", PORTAL, "old-app")).isFalse();
        assertThat(r.shownAt("acme", PORTAL)).containsExactly(PORTAL);
        assertThat(r.personApp("acme", PORTAL)).isTrue();
    }

    // ── Reading ─────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("the history decides: a stored row that disagrees is flagged and recorded once")
    void outsideChange() {
        DoorRegistry r = started();
        DoorRegistry.Door d = addDirect(r, "on");
        rows.get(d.id()).setSetting("OFF"); // changed in the database, not through the gateway
        r.refresh();
        r.refresh();
        assertThat(r.changedOutside(d.id())).isTrue();
        assertThat(r.ownSetting("acme", DIRECT).map(x -> x.setting())).contains(DoorSetting.ON);
        verify(audit, times(1)).auditIntentDoorOutsideChange("acme", DIRECT, 1L, 1L);
        // a change made here clears the flag
        saved(r.change("acme", d.id(), 1L, edit(null, null, null, null, "watch"), "s", "n", null));
        assertThat(r.changedOutside(d.id())).isFalse();
    }

    @Test
    @DisplayName("a refresh never goes back to an older version, and a failed one keeps the doors read")
    void neverBack() {
        DoorRegistry r = started();
        DoorRegistry.Door d = addDirect(r, "on");
        saved(r.change("acme", d.id(), 1L, edit(null, null, null, null, "watch"), "s", "n", null));
        // a reader that still sees version 1
        when(history.findLatestPerDoor()).thenReturn(List.of(entries.get(1)));
        r.refresh();
        assertThat(r.door("acme", DIRECT).orElseThrow().version()).isEqualTo(2L);
        when(history.findLatestPerDoor()).thenThrow(new QueryTimeoutException("down"));
        r.refresh();
        assertThat(r.refreshFailingSince()).isNotNull();
        assertThat(r.ownSetting("acme", DIRECT).map(x -> x.setting())).contains(DoorSetting.WATCH);
    }

    @Test
    @DisplayName("startup stops when the doors can't be read or a key is missing")
    void startup() {
        DoorRegistry r = registry();
        when(doors.countDoorKeys()).thenReturn(1L);
        assertThatThrownBy(r::afterSingletonsInstantiated).hasMessageContaining(DoorRegistry.KEYS_MISSING);
        when(doors.countDoorKeys()).thenThrow(new QueryTimeoutException("down"));
        assertThatThrownBy(r::afterSingletonsInstantiated).hasMessageContaining(DoorRegistry.STARTUP_READ_FAILED);
    }

    @Test
    @DisplayName("a door's history reads newest first, a page at a time")
    void historyPages() {
        DoorRegistry r = started();
        DoorRegistry.Door d = addDirect(r, "on");
        saved(r.change("acme", d.id(), 1L, edit(null, null, null, null, "watch"), "s", "n", null));
        saved(r.change("acme", d.id(), 2L, edit(null, null, null, null, "off"), "s", "n", null));
        List<DoorRegistry.HistoryEntry> first = r.history("acme", d.id(), 2, null);
        assertThat(first).extracting(DoorRegistry.HistoryEntry::version).containsExactly(3L, 2L);
        assertThat(first.get(0).setting()).isEqualTo("off");
        assertThat(first.get(0).from()).isEqualTo("watch");
        List<DoorRegistry.HistoryEntry> next = r.history("acme", d.id(), 2, first.get(1).id());
        assertThat(next).extracting(DoorRegistry.HistoryEntry::version).containsExactly(1L);
        assertThat(next.get(0).kind()).isEqualTo("ADDED");
        // another tenant's admin sees none of it
        assertThat(r.history("beta", d.id(), 10, null)).isEmpty();
        // a page link from another door gives nothing
        DoorRegistry.Door console = r.door("acme", CONSOLE).orElseThrow();
        assertThat(r.history("acme", console.id(), 10, first.get(0).id())).isEmpty();
    }

    @Test
    @DisplayName("the strictest own setting counts active doors of the tenants asked about")
    void strictestOwn() {
        DoorRegistry r = started();
        assertThat(r.strictestOwn(Set.of("acme"))).isNull();
        DoorRegistry.Door d = addDirect(r, "watch");
        assertThat(r.strictestOwn(Set.of("acme"))).isEqualTo(IntentMode.WATCH);
        assertThat(r.strictestOwn(Set.of("beta"))).isNull();
        saved(r.remove("acme", d.id(), 1L, REASON, "s", "n", null));
        assertThat(r.strictestOwn(Set.of("acme"))).isNull();
        Optional<DoorRegistry.Door> none = r.ownSetting("acme", DIRECT);
        assertThat(none).isEmpty();
    }

    private static DoorRegistry.Edit zone(String timeZone) {
        return new DoorRegistry.Edit(null, null, null, null, null, REASON, timeZone);
    }

    @Test
    @DisplayName("step 61: a door's time zone is UTC until set; a region name or UTC is taken, anything else refused "
            + "with nothing written; it is kept in the door's history, and a blank one sets UTC again")
    void timeZone() {
        DoorRegistry r = started();
        DoorRegistry.Door d = addDirect(r, "on");
        assertThat(d.timeZone()).isNull();
        assertThat(d.timeZoneShown()).isEqualTo(DoorRegistry.UTC);
        assertThat(r.zoneOf("acme", DIRECT)).isEqualTo(ZoneOffset.UTC);
        int before = entries.size();
        for (String bad : List.of("Mars/Olympus", "IST", "+05:30", "Asia/Kolkata; x", "asia/kolkata")) {
            assertThat(r.change("acme", d.id(), 1L, zone(bad), "s", "n", null)).as(bad)
                    .isEqualTo(new DoorRegistry.Invalid(DoorRegistry.BAD_ZONE));
        }
        assertThat(entries).hasSize(before);

        DoorRegistry.Door india = saved(r.change("acme", d.id(), 1L, zone(" Asia/Kolkata "), "s", "n", "req-z"));
        assertThat(india.timeZone()).isEqualTo("Asia/Kolkata");
        assertThat(india.version()).isEqualTo(2L);
        assertThat(india.zone()).isEqualTo(ZoneId.of("Asia/Kolkata"));
        assertThat(r.zoneOf("acme", DIRECT)).isEqualTo(ZoneId.of("Asia/Kolkata"));
        assertThat(entries.get(entries.size() - 1).getChanges()).isEqualTo("time zone");
        assertThat(r.change("acme", d.id(), 2L, zone("Asia/Kolkata"), "s", "n", null))
                .isInstanceOf(DoorRegistry.Unchanged.class);
        DoorRegistry.Door watched = saved(r.change("acme", d.id(), 2L, edit(null, null, null, null, "watch"), "s",
                "n", null));
        assertThat(watched.timeZone()).as("an edit that names no time zone keeps it").isEqualTo("Asia/Kolkata");

        DoorRegistry.Door utc = saved(r.change("acme", d.id(), 3L, zone(" "), "s", "n", null));
        assertThat(utc.timeZone()).isNull();
        assertThat(r.change("acme", d.id(), 4L, zone("UTC"), "s", "n", null))
                .isInstanceOf(DoorRegistry.Unchanged.class);
        assertThat(r.history("acme", d.id(), 10, null)).extracting(DoorRegistry.HistoryEntry::timeZone)
                .containsExactly("UTC", "Asia/Kolkata", "Asia/Kolkata", "UTC");

        DoorRegistry.Door paris = saved(r.add("acme", new DoorRegistry.Edit("desk-app", "Desk", true, null, "on",
                REASON, "Europe/Paris"), "s", "n", null));
        assertThat(paris.timeZone()).isEqualTo("Europe/Paris");
        assertThat(entries.get(entries.size() - 1).getChanges()).isEqualTo("name,words,channel,setting,time zone");
        assertThat(r.zoneOf("acme", "no-such-app")).isEqualTo(ZoneOffset.UTC);
        assertThat(DoorRegistry.zoneOrUtc("Gone/Zone")).as("a stored name no longer known").isEqualTo(ZoneOffset.UTC);
    }

    private static DoorRegistry.Edit newer(String newerMessage, Boolean words) {
        return new DoorRegistry.Edit(null, null, words, null, null, REASON, null, newerMessage);
    }

    @Test
    @DisplayName("step 73: a door ends earlier steps until it takes one request at a time; only a door that takes words "
            + "can, anything else is refused with nothing written; it is kept in the door's history")
    void newerMessage() {
        DoorRegistry r = started();
        DoorRegistry.Door console = r.door("acme", CONSOLE).orElseThrow();
        assertThat(console.newerMessage()).isNull();
        assertThat(console.newerMessageShown()).isEqualTo(NewerMessage.END_EARLIER);
        assertThat(r.newerMessageOf("acme", CONSOLE)).isEqualTo(NewerMessage.END_EARLIER);
        assertThat(r.newerMessageOf("acme", "no-such-app")).as("an app with no door").isEqualTo(NewerMessage.END_EARLIER);

        DoorRegistry.Door portal = saved(r.add("acme", new DoorRegistry.Edit(PORTAL, "Support portal", true, null,
                "on", REASON, null, "one-at-a-time"), "s", "n", null));
        assertThat(portal.newerMessage()).isEqualTo(NewerMessage.ONE_AT_A_TIME);
        assertThat(rows.get(portal.id()).getNewerMessage()).isEqualTo("ONE_AT_A_TIME");
        assertThat(entries.get(entries.size() - 1).getChanges()).isEqualTo("name,words,channel,setting,new messages");
        assertThat(entries.get(entries.size() - 1).getNewerMessage()).isEqualTo("ONE_AT_A_TIME");
        assertThat(r.newerMessageOf("acme", PORTAL)).isEqualTo(NewerMessage.ONE_AT_A_TIME);

        int before = entries.size();
        for (String bad : List.of("queue", "one at a time", "ONE-AT-A-TIME!", "reject")) {
            assertThat(r.change("acme", portal.id(), 1L, newer(bad, null), "s", "n", null)).as(bad)
                    .isEqualTo(new DoorRegistry.Invalid(DoorRegistry.BAD_NEWER));
        }
        assertThat(r.change("acme", portal.id(), 1L, newer(null, false), "s", "n", null))
                .as("a door that stops taking words can't keep holding messages")
                .isEqualTo(new DoorRegistry.Invalid(DoorRegistry.NEWER_NEEDS_WORDS));
        assertThat(entries).hasSize(before);
        DoorRegistry.Door direct = addDirect(r, "on");
        before = entries.size();
        assertThat(r.change("acme", direct.id(), 1L, newer("one-at-a-time", null), "s", "n", null))
                .as("a door with no words has no messages to hold")
                .isEqualTo(new DoorRegistry.Invalid(DoorRegistry.NEWER_NEEDS_WORDS));
        assertThat(entries).hasSize(before);

        assertThat(r.change("acme", portal.id(), 1L, newer(" ONE_AT_A_TIME ", null), "s", "n", null))
                .isInstanceOf(DoorRegistry.Unchanged.class);
        DoorRegistry.Door watched = saved(r.change("acme", portal.id(), 1L, edit(null, null, null, null, "watch"), "s",
                "n", null));
        assertThat(watched.newerMessage()).as("an edit that doesn't name it keeps it")
                .isEqualTo(NewerMessage.ONE_AT_A_TIME);
        DoorRegistry.Door ends = saved(r.change("acme", portal.id(), 2L, newer("end-earlier", null), "s", "n",
                "req-n"));
        assertThat(ends.newerMessage()).isNull();
        assertThat(rows.get(portal.id()).getNewerMessage()).isNull();
        assertThat(entries.get(entries.size() - 1).getChanges()).isEqualTo("new messages");
        assertThat(r.change("acme", portal.id(), 3L, newer(" ", null), "s", "n", null))
                .as("blank is the default").isInstanceOf(DoorRegistry.Unchanged.class);
        DoorRegistry.Door again = saved(r.change("acme", portal.id(), 3L, newer("one-at-a-time", null), "s", "n",
                null));
        assertThat(r.history("acme", portal.id(), 10, null)).extracting(DoorRegistry.HistoryEntry::newerMessage)
                .containsExactly("one-at-a-time", "end-earlier", "one-at-a-time", "one-at-a-time");
        assertThat(r.newerMessageOf("acme", PORTAL)).isEqualTo(NewerMessage.ONE_AT_A_TIME);

        // the console may hold messages too; removing a door puts its app back to the default
        saved(r.remove("acme", again.id(), 4L, REASON, "s", "n", null));
        assertThat(r.newerMessageOf("acme", PORTAL)).isEqualTo(NewerMessage.END_EARLIER);
        assertThat(saved(r.change("acme", console.id(), console.version(), newer("one-at-a-time", null), "s", "n",
                null)).newerMessage()).isEqualTo(NewerMessage.ONE_AT_A_TIME);
    }

    @Test
    @DisplayName("step 73: a stored row whose new-message choice disagrees with its history is flagged")
    void newerMessageOutside() {
        DoorRegistry r = started();
        DoorRegistry.Door portal = saved(r.add("acme", new DoorRegistry.Edit(PORTAL, "Support portal", true, null,
                "on", REASON), "s", "n", null));
        rows.get(portal.id()).setNewerMessage("ONE_AT_A_TIME"); // changed in the database, not through the gateway
        r.refresh();
        assertThat(r.changedOutside(portal.id())).isTrue();
        assertThat(r.newerMessageOf("acme", PORTAL)).as("the history decides").isEqualTo(NewerMessage.END_EARLIER);
    }

    @Test
    @DisplayName("step 73: the choice reads in any case, with dashes or underscores; stored values the code doesn't "
            + "know read as the default")
    void newerMessageNames() {
        assertThat(NewerMessage.END_EARLIER.wire()).isEqualTo("end-earlier");
        assertThat(NewerMessage.ONE_AT_A_TIME.wire()).isEqualTo("one-at-a-time");
        assertThat(NewerMessage.parse(" One_At_A_Time ")).contains(NewerMessage.ONE_AT_A_TIME);
        assertThat(NewerMessage.parse("END-EARLIER")).contains(NewerMessage.END_EARLIER);
        assertThat(NewerMessage.parse("")).isEmpty();
        assertThat(NewerMessage.parse(null)).isEmpty();
        assertThat(NewerMessage.parse("enqueue")).isEmpty();
        assertThat(NewerMessage.stored(null)).isEqualTo(NewerMessage.END_EARLIER);
        assertThat(NewerMessage.stored("SOMETHING_NEW")).isEqualTo(NewerMessage.END_EARLIER);
        assertThat(NewerMessage.stored("ONE_AT_A_TIME")).isEqualTo(NewerMessage.ONE_AT_A_TIME);
    }
}
