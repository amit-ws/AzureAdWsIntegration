package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Review;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Status;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataIntegrityViolationException;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The two marks' rules that hold without a database (build order step 39): when the marks or an address can't be
 * read, nothing counts as marked; the copy kept per tenant is read again on time and at once after a change; the API's
 * words for the marks; why a waiting mark no longer applies; and that only a trusted server's change asks for its
 * drafts again.
 */
class TrustMarksTest {

    private final IntentTrustMarkRepository rows = mock(IntentTrustMarkRepository.class);
    private final IntentPendingChangeRepository changes = mock(IntentPendingChangeRepository.class);
    private final IntentCapabilitySnapshotRepository snapshots = mock(IntentCapabilitySnapshotRepository.class);
    private final ToolLabelCatalog catalog = mock(ToolLabelCatalog.class);

    private TrustMarks marks(long refreshMs) {
        IntentProperties p = new IntentProperties();
        p.getLabels().setRefreshMs(refreshMs);
        return new TrustMarks(rows, changes, snapshots, catalog, null, p);
    }

    private static IntentTrustMarkEntity mark(String kind, String protocol, String owner, String address) {
        return IntentTrustMarkEntity.builder().id(UUID.randomUUID()).wsTenantName("t").kind(kind).protocol(protocol)
                .ownerName(owner).endpointS256(address).status(IntentTrustMarkEntity.ACTIVE).activeSlot(1)
                .setAt(LocalDateTime.now()).build();
    }

    @Test
    @DisplayName("an agent counts as marked only at the address it was marked for; missing names, a failed read or an "
            + "unknown address count as not marked")
    void gatewayOnly() {
        TrustMarks m = marks(60_000);
        when(rows.findByWsTenantNameAndStatus("t", IntentTrustMarkEntity.ACTIVE)).thenReturn(List.of(
                mark(IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "news", "e-news"),
                mark(IntentTrustMarkEntity.TRUSTED_SERVER, "MCP", "ops", "e-ops")));
        when(catalog.addressOf("t", "A2A", "news")).thenReturn("e-news");
        when(catalog.addressOf("t", "MCP", "ops")).thenReturn("e-ops");
        assertThat(m.gatewayOnly("t", "A2A", "news")).isTrue();
        assertThat(m.gatewayOnly("t", "MCP", "ops")).as("trusted isn't acting only through the gateway").isFalse();
        assertThat(m.gatewayOnly("t", "A2A", "advisor")).isFalse();
        assertThat(m.gatewayOnly(null, "A2A", "news")).isFalse();
        assertThat(m.gatewayOnly("t", null, "news")).isFalse();
        assertThat(m.gatewayOnly("t", "A2A", null)).isFalse();

        when(catalog.addressOf("t", "A2A", "news")).thenReturn("e-moved");
        assertThat(m.gatewayOnly("t", "A2A", "news")).as("moved").isFalse();
        when(catalog.addressOf("t", "A2A", "news")).thenReturn(null);
        assertThat(m.gatewayOnly("t", "A2A", "news")).as("can't tell where it is").isFalse();
        when(catalog.addressOf("t", "A2A", "news")).thenThrow(new IllegalStateException("labels down"));
        assertThat(m.gatewayOnly("t", "A2A", "news")).isFalse();

        TrustMarks down = marks(60_000);
        when(rows.findByWsTenantNameAndStatus("u", IntentTrustMarkEntity.ACTIVE))
                .thenThrow(new IllegalStateException("database down"));
        assertThat(down.gatewayOnly("u", "A2A", "news")).isFalse();
    }

    @Test
    @DisplayName("each tenant's marks are read again once the refresh time passes, and at once after a change here")
    void readAgainOnTimeAndAfterAChange() {
        when(catalog.addressOf("t", "A2A", "news")).thenReturn("e-news");
        when(rows.findByWsTenantNameAndStatus("t", IntentTrustMarkEntity.ACTIVE)).thenReturn(List.of())
                .thenReturn(List.of(mark(IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "news", "e-news")));
        TrustMarks held = marks(60_000);
        assertThat(held.gatewayOnly("t", "A2A", "news")).isFalse();
        assertThat(held.gatewayOnly("t", "A2A", "news")).as("still the copy read a moment ago").isFalse();
        verify(rows, times(1)).findByWsTenantNameAndStatus("t", IntentTrustMarkEntity.ACTIVE);
        held.forget("t");
        held.forget(null);
        assertThat(held.gatewayOnly("t", "A2A", "news")).isTrue();

        IntentTrustMarkRepository fresh = mock(IntentTrustMarkRepository.class);
        when(fresh.findByWsTenantNameAndStatus("t", IntentTrustMarkEntity.ACTIVE)).thenReturn(List.of());
        IntentProperties p = new IntentProperties();
        p.getLabels().setRefreshMs(0);
        TrustMarks always = new TrustMarks(fresh, changes, snapshots, catalog, null, p);
        always.gatewayOnly("t", "A2A", "news");
        always.gatewayOnly("t", "A2A", "news");
        verify(fresh, times(2)).findByWsTenantNameAndStatus("t", IntentTrustMarkEntity.ACTIVE);
    }

    @Test
    @DisplayName("the API's words for the marks, in any case and spacing; anything else is no mark")
    void words() {
        assertThat(TrustMarks.kindOf(" Gateway-Only ")).isEqualTo(IntentTrustMarkEntity.GATEWAY_ONLY);
        assertThat(TrustMarks.kindOf("TRUSTED-SERVER")).isEqualTo(IntentTrustMarkEntity.TRUSTED_SERVER);
        assertThat(TrustMarks.kindOf("trusted")).isNull();
        assertThat(TrustMarks.kindOf("GATEWAY_ONLY")).as("the stored name isn't the API's word").isNull();
        assertThat(TrustMarks.kindOf(null)).isNull();
        assertThat(TrustMarks.wordOf(IntentTrustMarkEntity.GATEWAY_ONLY)).isEqualTo("gateway-only");
        assertThat(TrustMarks.wordOf(IntentTrustMarkEntity.TRUSTED_SERVER)).isEqualTo("trusted-server");
        assertThat(TrustMarks.markKindOf(IntentPendingChangeEntity.MARK_GATEWAY_ONLY))
                .isEqualTo(IntentTrustMarkEntity.GATEWAY_ONLY);
        assertThat(TrustMarks.markKindOf(IntentPendingChangeEntity.MARK_TRUSTED_SERVER))
                .isEqualTo(IntentTrustMarkEntity.TRUSTED_SERVER);
        assertThat(TrustMarks.markKindOf(IntentPendingChangeEntity.LABEL_LOOSEN)).isNull();
        assertThat(TrustMarks.markKindOf(null)).isNull();
        assertThat(TrustMarks.isMark(null)).isFalse();
        assertThat(TrustMarks.isMark(IntentPendingChangeEntity.builder().kind(null).build())).isFalse();
        assertThat(TrustMarks.isMark(IntentPendingChangeEntity.builder()
                .kind(IntentPendingChangeEntity.MARK_TRUSTED_SERVER).build())).isTrue();
        assertThat(TrustMarks.subjectOf(IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "news"))
                .isEqualTo(TrustMarks.subjectOf(IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "news"))
                .isNotEqualTo(TrustMarks.subjectOf(IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "advisor"))
                .isNotEqualTo(TrustMarks.subjectOf(IntentTrustMarkEntity.TRUSTED_SERVER, "A2A", "news"));
    }

    @Test
    @DisplayName("what a second admin is asked, in plain words, for each mark")
    void summary() {
        Map<String, Object> agent = TrustMarks.summary(IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "news");
        assertThat(agent).containsEntry("title", "Mark the agent 'news' as acting only through the gateway")
                .containsEntry("secondAdminText", TrustMarks.WAITS_GATEWAY_ONLY);
        assertThat((String) agent.get("effect")).contains("without a card").contains("take the mark away at once");
        assertThat(agent).extractingByKey("mark").isEqualTo(Map.of("kind", "gateway-only", "protocol", "A2A",
                "owner", "news", "what", "agent"));
        Map<String, Object> server = TrustMarks.summary(IntentTrustMarkEntity.TRUSTED_SERVER, "MCP", "ops");
        assertThat(server).containsEntry("title", "Mark the server 'ops' as trusted")
                .containsEntry("secondAdminText", TrustMarks.WAITS_TRUSTED);
        for (Map<String, Object> s : List.of(agent, server)) {
            for (Object text : List.of(s.get("title"), s.get("effect"), s.get("secondAdminText"))) {
                assertThat((String) text).as("plain words").doesNotContain("—").doesNotContain("GATEWAY_ONLY")
                        .doesNotContain("TRUSTED_SERVER").doesNotContain("A2A").doesNotContain("MCP");
            }
        }
    }

    @Test
    @DisplayName("a waiting mark no longer applies when its agent is gone, moved or was marked meanwhile")
    void moved() {
        TrustMarks m = marks(60_000);
        IntentPendingChangeEntity c = IntentPendingChangeEntity.builder().wsTenantName("t")
                .kind(IntentPendingChangeEntity.MARK_GATEWAY_ONLY)
                .requestJson("{\"kind\":\"GATEWAY_ONLY\",\"protocol\":\"A2A\",\"owner\":\"news\","
                        + "\"endpointS256\":\"e-news\",\"reason\":\"r\"}").build();
        when(snapshots.ownerAddresses("t")).thenReturn(List.of());
        assertThat(m.moved(c)).contains(String.format(TrustMarks.GONE, "agent"));

        when(snapshots.ownerAddresses("t")).thenReturn(List.<Object[]>of(new Object[]{"A2A", "news", "e-news-2"}));
        when(catalog.addressOf("t", "A2A", "news")).thenReturn("e-news-2");
        assertThat(m.moved(c)).contains(String.format(TrustMarks.MOVED, "agent"));
        when(catalog.addressOf("t", "A2A", "news")).thenReturn(null);
        assertThat(m.moved(c)).as("can't tell where it is now").contains(String.format(TrustMarks.MOVED, "agent"));

        when(catalog.addressOf("t", "A2A", "news")).thenReturn("e-news");
        when(rows.findByWsTenantNameAndStatus("t", IntentTrustMarkEntity.ACTIVE)).thenReturn(List.of());
        assertThat(m.moved(c)).isEmpty();
        when(rows.findByWsTenantNameAndStatus("t", IntentTrustMarkEntity.ACTIVE)).thenReturn(List.of(
                mark(IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "news", "e-older")));
        assertThat(m.moved(c)).as("a mark at an older address is replaced on approval").isEmpty();
        when(rows.findByWsTenantNameAndStatus("t", IntentTrustMarkEntity.ACTIVE)).thenReturn(List.of(
                mark(IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "news", "e-news")));
        assertThat(m.moved(c)).contains(TrustMarks.MARKED_MEANWHILE);
    }

    @Test
    @DisplayName("only a trusted server's mark asks for its drafts again; a failed request never fails the change")
    void changed() {
        TrustMarks m = marks(60_000);
        ApplicationEventPublisher events = mock(ApplicationEventPublisher.class);
        m.setEvents(events);
        m.changed("t", IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "news");
        verify(events, never()).publishEvent(any(Object.class));
        m.changed("t", IntentTrustMarkEntity.TRUSTED_SERVER, "MCP", "ops");
        verify(events).publishEvent(new TrustMarks.Changed("t", IntentTrustMarkEntity.TRUSTED_SERVER, "MCP", "ops"));
        doThrow(new IllegalStateException("queue full")).when(events).publishEvent(any(Object.class));
        m.changed("t", IntentTrustMarkEntity.TRUSTED_SERVER, "MCP", "ops");
        marks(60_000).changed("t", IntentTrustMarkEntity.TRUSTED_SERVER, "MCP", "ops"); // no publisher: nothing
    }

    @Test
    @DisplayName("asking checks its words before reading anything, and two admins asking at once get one waiting mark")
    void askRefusesFirstAndOneWaits() {
        TrustMarks m = marks(60_000);
        assertThat(m.ask("t", "nope", "news", "A long enough reason.", "a", "s", Instant.now()).status())
                .isEqualTo(Status.BAD_REQUEST);
        assertThat(m.ask("t", "gateway-only", "news", "short", "a", "s", Instant.now()).status())
                .isEqualTo(Status.BAD_REQUEST);
        verifyNoInteractions(rows, changes, snapshots, catalog);

        when(snapshots.ownerAddresses("t")).thenReturn(List.<Object[]>of(new Object[]{"A2A", "news", "e-news"}));
        when(catalog.addressOf("t", "A2A", "news")).thenReturn("e-news");
        when(rows.lockActive(anyString(), anyString(), anyString(), anyString())).thenReturn(Optional.empty());
        when(changes.findFirstByWsTenantNameAndKindAndSubjectIdAndStatus(anyString(), anyString(), any(),
                anyString())).thenReturn(Optional.empty());
        when(changes.saveAndFlush(any())).thenThrow(new DataIntegrityViolationException("uk"));
        Review r = m.ask("t", "gateway-only", "news", "A long enough reason.", "a", "s", Instant.now());
        assertThat(r.status()).isEqualTo(Status.CONFLICT);
        assertThat(r.message()).isEqualTo(String.format(TrustMarks.MARK_WAITING, "agent", "another admin"));
    }

    @Test
    @DisplayName("the development setup marks nothing where it can't tell the address")
    void seedNeedsAnAddress() {
        TrustMarks m = marks(60_000);
        assertThat(m.seed("t", IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "news", null, DevSeed.ACTOR, "r",
                Instant.now())).isFalse();
        verifyNoInteractions(rows);
        when(rows.findByWsTenantNameAndKindAndProtocolAndOwnerNameOrderBySetAtDesc(eq("t"), anyString(),
                anyString(), anyString())).thenReturn(List.of());
        when(rows.lockActive(anyString(), anyString(), anyString(), anyString())).thenReturn(Optional.empty());
        when(rows.saveAndFlush(any())).thenThrow(new DataIntegrityViolationException("uk"));
        assertThat(m.seed("t", IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "news", "e-news", DevSeed.ACTOR, "r",
                Instant.now())).as("another copy marked it first").isFalse();
    }

    @Test
    @DisplayName("the list says an agent hands work over only when that can be read")
    void listReadsHandoversSafely() {
        TrustMarks m = marks(60_000);
        when(snapshots.ownerAddresses("t")).thenReturn(List.<Object[]>of(new Object[]{"A2A", "news", "e-news"},
                new Object[]{"A2A", "advisor", "e-advisor"}, new Object[]{"MCP", "ops", "e-ops"}));
        when(rows.findByWsTenantNameOrderBySetAtDesc("t")).thenReturn(List.of());
        SetupService.OwnerFacts owners = mock(SetupService.OwnerFacts.class);
        when(owners.handsOver("t", "news")).thenReturn(true);
        when(owners.handsOver("t", "advisor")).thenThrow(new IllegalStateException("agents down"));
        m.setOwners(owners);
        Review r = m.list("t", "s", Instant.now());
        assertThat(r.status()).isEqualTo(Status.DONE);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> agents = (List<Map<String, Object>>) r.body().get("agents");
        assertThat(agents).extracting(a -> a.get("owner")).containsExactly("advisor", "news");
        assertThat(agents).extracting(a -> a.get("handsOver")).containsExactly(false, true);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> servers = (List<Map<String, Object>>) r.body().get("servers");
        assertThat(servers).singleElement().satisfies(s -> assertThat(s).containsEntry("owner", "ops")
                .containsEntry("kind", "trusted-server").doesNotContainKey("handsOver"));
    }
}
