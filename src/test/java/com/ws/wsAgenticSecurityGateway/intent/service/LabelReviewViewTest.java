package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.AgentCapabilityProfile;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.AgentCapabilityProfileRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.setup.DeclaredBaseline;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The admin's view of the tool labels (engine plan, build order step 7): the labels in use, and which of a tenant's
 * tools and skills nobody reviewed, by agent, profile and server, never showing another tenant's. Reads the real
 * shipped labels file.
 */
class LabelReviewViewTest {

    private static final String MINE = "acme.example";
    private static final String THEIRS = "other.example";
    private static final UUID HELPER = UUID.fromString("00000000-0000-0000-0000-0000000000b1");
    private static final UUID STRANGER = UUID.fromString("00000000-0000-0000-0000-0000000000b2");
    private static final UUID READER = UUID.fromString("00000000-0000-0000-0000-0000000000b3");
    private static final UUID PROFILE = UUID.fromString("00000000-0000-0000-0000-0000000000c1");
    private static final UUID THEIR_PROFILE = UUID.fromString("00000000-0000-0000-0000-0000000000c2");

    private final AgentCapabilityFilterService grants = mock(AgentCapabilityFilterService.class);
    private final CapabilityRegistryService registry = mock(CapabilityRegistryService.class);
    private final GatewayAgentRepository agents = mock(GatewayAgentRepository.class);
    private final AgentCapabilityProfileRepository profiles = mock(AgentCapabilityProfileRepository.class);
    private final GatewayServerConfigRepository servers = mock(GatewayServerConfigRepository.class);
    private final DeclaredBaseline baseline = mock(DeclaredBaseline.class);
    private final Map<String, DeclaredBaseline.Changed> changedSinceFirstSeen = new HashMap<>();
    private final Map<String, CapabilityDescriptor> registered = new LinkedHashMap<>();
    private final Map<UUID, Map<String, Set<String>>> byAgent = new HashMap<>();

    private LabelReviewView view;

    @BeforeEach
    void setUp() {
        IntentProperties props = new IntentProperties();
        ToolLabelCatalog catalog = new ToolLabelCatalog(props);
        LabelCoverageReport coverage = new LabelCoverageReport(grants, registry, catalog, agents);
        view = new LabelReviewView(catalog, coverage, registry, grants, agents, profiles, servers, baseline);
        when(baseline.byName(anyString(), any())).thenAnswer(inv -> MINE.equals(inv.getArgument(0))
                ? Map.copyOf(changedSinceFirstSeen) : Map.of());

        when(registry.getAllCapabilities()).thenAnswer(inv -> List.copyOf(registered.values()));
        when(registry.lookupByPublicName(anyString()))
                .thenAnswer(inv -> Optional.ofNullable(registered.get(inv.<String>getArgument(0))));
        when(grants.grantsByAgent()).thenAnswer(inv -> byAgent);
        when(grants.grantsOfProfile(any())).thenReturn(granted(Set.of(), Set.of()));

        when(servers.findAllByWsTenantNameOrderByServerNameAsc(MINE)).thenReturn(List.of(server("alphavantage")));
        when(servers.findAllByWsTenantNameOrderByServerNameAsc(THEIRS)).thenReturn(List.of(server("ledger")));
        when(agents.findAllByWsTenantName(MINE)).thenReturn(List.of(agent(HELPER, "helper", MINE),
                agent(READER, "news", MINE)));
        when(agents.findAllByWsTenantName(THEIRS)).thenReturn(List.of(agent(STRANGER, "stranger", THEIRS)));
        when(profiles.findAllByWsTenantName(MINE)).thenReturn(List.of(profile(PROFILE, "Helper Access", MINE)));
        when(profiles.findAllByWsTenantName(THEIRS))
                .thenReturn(List.of(profile(THEIR_PROFILE, "Ledger Access", THEIRS)));

        tool("alphavantage", "GLOBAL_QUOTE", schema("symbol"));
        tool("alphavantage", "WEEKLY_REPORT", schema("symbol"));
        tool("alphavantage", "UNUSED_TOOL", schema("q"));
        tool("ledger", "WIPE", schema("id"));
        skill("news", "sentiment");
        skill("news", "gossip");
        skill("stranger", "secret");
    }

    @Test
    @DisplayName("Every shipped label is listed with its inputs, and whether this tenant has it registered and it fits")
    void labelsInUse() {
        Map<String, Object> out = view.forTenant(MINE);
        assertThat(out.get("source")).isEqualTo("bundled");
        List<Map<String, Object>> labels = rows(out.get("labels"));
        assertThat(labels).hasSize(16);
        Map<String, Object> quote = byName(labels, "alphavantage_GLOBAL_QUOTE");
        assertThat(quote).containsEntry("type", "TOOL").containsEntry("effect", "read")
                .containsEntry("targetArg", "symbol").containsEntry("targetIsList", false)
                .containsEntry("outsideContent", false).containsEntry("registered", true).containsEntry("fits", true);
        assertThat(byName(labels, "broker_place_order")).containsEntry("effect", "write")
                .containsEntry("registered", false).containsEntry("fits", null);
        assertThat(byName(labels, "news.sentiment")).containsEntry("type", "SKILL").containsEntry("registered", true);
    }

    @Test
    @DisplayName("A label whose tool changed since the gateway first kept it is flagged; no other label is")
    void changedSinceFirstSeen() {
        UUID item = UUID.randomUUID();
        LocalDateTime first = LocalDateTime.of(2026, 12, 14, 4, 22, 20);
        LocalDateTime last = LocalDateTime.of(2026, 12, 14, 5, 1, 0);
        changedSinceFirstSeen.put(DeclaredBaseline.key("TOOL", "alphavantage_GLOBAL_QUOTE"),
                new DeclaredBaseline.Changed(item, "TOOL", "alphavantage_GLOBAL_QUOTE", first, last, 2));
        // A changed tool whose label isn't registered for this tenant isn't flagged.
        changedSinceFirstSeen.put(DeclaredBaseline.key("TOOL", "broker_place_order"),
                new DeclaredBaseline.Changed(UUID.randomUUID(), "TOOL", "broker_place_order", first, last, 1));
        List<Map<String, Object>> labels = rows(view.forTenant(MINE).get("labels"));
        assertThat(map(byName(labels, "alphavantage_GLOBAL_QUOTE").get("changed")))
                .containsEntry("item", item).containsEntry("firstSeenAt", "2026-12-14T04:22:20Z")
                .containsEntry("lastChangedAt", "2026-12-14T05:01:00Z").containsEntry("changes", 2);
        assertThat(byName(labels, "broker_place_order")).containsEntry("changed", null);
        assertThat(byName(labels, "alphavantage_COMPANY_OVERVIEW")).containsEntry("changed", null);
        // The same name changed under a skill's kind doesn't flag the tool's label.
        changedSinceFirstSeen.clear();
        changedSinceFirstSeen.put(DeclaredBaseline.key("SKILL", "alphavantage_GLOBAL_QUOTE"),
                new DeclaredBaseline.Changed(item, "SKILL", "alphavantage_GLOBAL_QUOTE", first, last, 1));
        assertThat(byName(rows(view.forTenant(MINE).get("labels")), "alphavantage_GLOBAL_QUOTE"))
                .containsEntry("changed", null);
        verify(baseline, never()).byName(eq(THEIRS), any());
    }

    @Test
    @DisplayName("A label that no longer fits its tool reads as not fitting, and the tool as a mismatch")
    void misfit() {
        tool("alphavantage", "GLOBAL_QUOTE", schema("ticker_code"));
        Map<String, Object> out = view.forTenant(MINE);
        assertThat(byName(rows(out.get("labels")), "alphavantage_GLOBAL_QUOTE")).containsEntry("fits", false);
        Map<String, Object> row = byPublicName(rows(out.get("registered")), "alphavantage_GLOBAL_QUOTE");
        assertThat(row).containsEntry("review", "mismatch").containsEntry("effect", null);
    }

    @Test
    @DisplayName("Each of the tenant's registered tools and skills reads reviewed, with its effect, or not reviewed")
    void registeredByServer() {
        List<Map<String, Object>> reg = rows(view.forTenant(MINE).get("registered"));
        assertThat(reg).extracting(r -> r.get("publicName")).containsExactly(
                "alphavantage_GLOBAL_QUOTE", "alphavantage_UNUSED_TOOL", "alphavantage_WEEKLY_REPORT",
                "news.gossip", "news.sentiment");
        assertThat(byPublicName(reg, "alphavantage_GLOBAL_QUOTE")).containsEntry("server", "alphavantage")
                .containsEntry("name", "GLOBAL_QUOTE").containsEntry("type", "TOOL")
                .containsEntry("review", "reviewed").containsEntry("effect", "read");
        assertThat(byPublicName(reg, "alphavantage_WEEKLY_REPORT")).containsEntry("review", "none")
                .containsEntry("effect", null);
        assertThat(byPublicName(reg, "news.gossip")).containsEntry("server", "news").containsEntry("type", "SKILL")
                .containsEntry("review", "none");
    }

    @Test
    @DisplayName("Agents and profiles granted something nobody reviewed are named with those tools; the rest are not")
    void gapsByAgentAndProfile() {
        byAgent.put(HELPER, granted(Set.of("alphavantage_GLOBAL_QUOTE", "alphavantage_WEEKLY_REPORT"),
                Set.of("news.gossip")));
        byAgent.put(READER, granted(Set.of("alphavantage_GLOBAL_QUOTE"), Set.of("news.sentiment")));
        when(grants.grantsOfProfile(PROFILE)).thenReturn(granted(Set.of("alphavantage_WEEKLY_REPORT"), Set.of()));

        Map<String, Object> notReviewed = map(view.forTenant(MINE).get("notReviewed"));
        List<Map<String, Object>> agentRows = rows(notReviewed.get("agents"));
        assertThat(agentRows).extracting(r -> r.get("name")).containsExactly("helper");
        Map<String, Object> helper = agentRows.get(0);
        assertThat(helper).containsEntry("id", HELPER.toString());
        assertThat(rows(helper.get("tools"))).singleElement().satisfies(t -> assertThat(t)
                .containsEntry("publicName", "alphavantage_WEEKLY_REPORT").containsEntry("server", "alphavantage")
                .containsEntry("name", "WEEKLY_REPORT").containsEntry("review", "none"));
        assertThat(rows(helper.get("skills"))).extracting(s -> s.get("publicName")).containsExactly("news.gossip");

        List<Map<String, Object>> profileRows = rows(notReviewed.get("profiles"));
        assertThat(profileRows).extracting(r -> r.get("name")).containsExactly("Helper Access");
        assertThat(rows(profileRows.get(0).get("tools"))).extracting(t -> t.get("publicName"))
                .containsExactly("alphavantage_WEEKLY_REPORT");

        // Registered, not reviewed and granted to no agent of this tenant: only UNUSED_TOOL.
        assertThat(notReviewed).containsEntry("ungrantedTools", 1).containsEntry("ungrantedSkills", 0);
    }

    @Test
    @DisplayName("Nothing unreviewed granted: no agent or profile is named, and the counts say what is left ungranted")
    void allReviewed() {
        byAgent.put(READER, granted(Set.of("alphavantage_GLOBAL_QUOTE"), Set.of("news.sentiment")));
        Map<String, Object> notReviewed = map(view.forTenant(MINE).get("notReviewed"));
        assertThat(rows(notReviewed.get("agents"))).isEmpty();
        assertThat(rows(notReviewed.get("profiles"))).isEmpty();
        assertThat(notReviewed).containsEntry("ungrantedTools", 2).containsEntry("ungrantedSkills", 1);
    }

    @Test
    @DisplayName("Another tenant's servers, agents, skills and profiles never appear, even when they have gaps")
    void otherTenantsStayOut() throws Exception {
        byAgent.put(STRANGER, granted(Set.of("ledger_WIPE"), Set.of("stranger.secret")));
        when(grants.grantsOfProfile(THEIR_PROFILE)).thenReturn(granted(Set.of("ledger_WIPE"), Set.of()));
        String json = new ObjectMapper().writeValueAsString(view.forTenant(MINE));
        assertThat(json).doesNotContain("ledger").doesNotContain("stranger").doesNotContain("Ledger Access")
                .doesNotContain(STRANGER.toString()).doesNotContain(THEIR_PROFILE.toString());

        Map<String, Object> theirs = view.forTenant(THEIRS);
        assertThat(rows(theirs.get("registered"))).extracting(r -> r.get("publicName"))
                .containsExactly("ledger_WIPE", "stranger.secret");
        assertThat(rows(map(theirs.get("notReviewed")).get("agents"))).extracting(r -> r.get("name"))
                .containsExactly("stranger");
        assertThat(new ObjectMapper().writeValueAsString(theirs)).doesNotContain("alphavantage_WEEKLY_REPORT")
                .doesNotContain("helper");
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────────────────

    private static String schema(String... inputs) {
        StringBuilder s = new StringBuilder("{\"type\":\"object\",\"properties\":{");
        for (int i = 0; i < inputs.length; i++) {
            s.append(i == 0 ? "" : ",").append('"').append(inputs[i]).append("\":{\"type\":\"string\"}");
        }
        return s.append("}}").toString();
    }

    private void tool(String server, String name, String schema) {
        String publicName = server + "_" + name;
        registered.put(publicName, CapabilityDescriptor.builder().publicName(publicName).originalName(name)
                .serverConfigName(server).type(CapabilityDescriptor.CapabilityType.TOOL).inputSchema(schema).build());
    }

    private void skill(String agent, String name) {
        String publicName = agent + "." + name;
        registered.put(publicName, CapabilityDescriptor.builder().publicName(publicName).originalName(name)
                .serverConfigName(agent).type(CapabilityDescriptor.CapabilityType.SKILL).protocol("A2A").build());
    }

    private static GatewayServerConfigEntity server(String name) {
        GatewayServerConfigEntity s = new GatewayServerConfigEntity();
        s.setServerName(name);
        return s;
    }

    private static GatewayAgentEntity agent(UUID id, String name, String tenant) {
        GatewayAgentEntity a = new GatewayAgentEntity();
        a.setId(id);
        a.setAgentName(name);
        a.setWsTenantName(tenant);
        return a;
    }

    private static AgentCapabilityProfile profile(UUID id, String name, String tenant) {
        AgentCapabilityProfile p = new AgentCapabilityProfile();
        p.setId(id);
        p.setName(name);
        p.setWsTenantName(tenant);
        return p;
    }

    private static Map<String, Set<String>> granted(Set<String> tools, Set<String> skills) {
        Map<String, Set<String>> m = new HashMap<>();
        m.put("TOOL", tools);
        m.put("SKILL", skills);
        return m;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Object o) {
        return (List<Map<String, Object>>) o;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    private static Map<String, Object> byName(List<Map<String, Object>> rows, String name) {
        return rows.stream().filter(r -> name.equals(r.get("name"))).findFirst().orElseThrow();
    }

    private static Map<String, Object> byPublicName(List<Map<String, Object>> rows, String name) {
        return rows.stream().filter(r -> name.equals(r.get("publicName"))).findFirst().orElseThrow();
    }
}
