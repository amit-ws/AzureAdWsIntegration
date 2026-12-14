package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.web.A2aAdminController;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.data.domain.PageRequest;
import org.springframework.test.context.TestPropertySource;

import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;

/**
 * The same agent name in two tenants (engine M2, plan step 28, design decision 9): each tenant keeps its own records of
 * what the agent declares, and neither touches the other's. The registry of callable skills is shared, as today, so the
 * later listing notes the clash in plain words.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true"})
class SameAgentNameTwoTenantsDbTest {

    private static final String SUFFIX = UUID.randomUUID().toString().substring(0, 8);
    private static final String FIRST = "two-tenants-a-" + SUFFIX;
    private static final String SECOND = "two-tenants-b-" + SUFFIX;
    private static final String AGENT = "shared-name-" + SUFFIX;
    private static final String CLASH = "Another tenant has an agent with the same name. The gateway serves the skills "
            + "of whichever was registered last, so the two may not stay apart.";

    @MockBean(name = SetupExecutors.CAPABILITY_PIN_EXECUTOR)
    private Executor inline;

    @Autowired
    private A2aAdminController admin;
    @Autowired
    private IntentCapabilitySnapshotRepository snapshots;
    @Autowired
    private IntentCapabilitySyncRepository syncs;

    @BeforeEach
    void inline() {
        doAnswer(inv -> {
            ((Runnable) inv.getArgument(0)).run();
            return null;
        }).when(inline).execute(any());
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void eachTenantKeepsItsOwnRowsAndTheLaterListingNotesTheClash() {
        TenantContext.set(FIRST);
        assertThat(admin.importCards(card("one", "http://127.0.0.1:9/first/")).getBody())
                .containsEntry("registered", 1);
        List<IntentCapabilitySnapshotEntity> firstRows = rows(FIRST);
        assertThat(lastSync(FIRST).getNotes()).isNull();

        TenantContext.set(SECOND);
        assertThat(admin.importCards(card("two", "http://127.0.0.1:9/second/")).getBody())
                .containsEntry("registered", 1);

        List<IntentCapabilitySnapshotEntity> secondRows = rows(SECOND);
        assertThat(keys(firstRows)).containsExactlyInAnyOrder("CARD/card", "SKILL/one");
        assertThat(keys(secondRows)).containsExactlyInAnyOrder("CARD/card", "SKILL/two");
        Set<UUID> firstIds = firstRows.stream().map(IntentCapabilitySnapshotEntity::getId).collect(Collectors.toSet());
        assertThat(secondRows).noneMatch(r -> firstIds.contains(r.getId()));
        assertThat(lastSync(SECOND).getNotes()).isEqualTo(CLASH);

        List<IntentCapabilitySnapshotEntity> firstAfter = rows(FIRST);
        assertThat(firstAfter).allMatch(r -> "ACTIVE".equals(r.getStatus()) && r.getChangeCount() == 0);
        assertThat(syncs.findByWsTenantNameAndProtocolAndOwnerNameOrderByAppliedAtDesc(FIRST, "A2A", AGENT,
                PageRequest.of(0, 10))).hasSize(1);
    }

    private static String card(String skill, String url) {
        return "{\"name\":\"" + AGENT + "\",\"description\":\"An agent.\",\"url\":\"" + url + "\","
                + "\"skills\":[{\"id\":\"" + skill + "\",\"name\":\"" + skill + "\",\"description\":\"Does it.\","
                + "\"tags\":[\"t\"]}]}";
    }

    private List<IntentCapabilitySnapshotEntity> rows(String tenant) {
        return snapshots.findByWsTenantNameAndProtocolAndOwnerName(tenant, "A2A", AGENT);
    }

    private static List<String> keys(List<IntentCapabilitySnapshotEntity> rows) {
        return rows.stream().map(r -> r.getKind() + "/" + r.getUpstreamKey()).toList();
    }

    private IntentCapabilitySyncEntity lastSync(String tenant) {
        return syncs.findByWsTenantNameAndProtocolAndOwnerNameOrderByAppliedAtDesc(tenant, "A2A", AGENT,
                PageRequest.of(0, 10)).stream().max(Comparator.comparing(IntentCapabilitySyncEntity::getAppliedAt))
                .orElseThrow();
    }
}
