package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.AgentCapabilityProfileAssignment;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.AgentCapabilityProfileAssignmentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySnapshotChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Review;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Status;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.InstanceOfAssertFactories.LIST;
import static org.assertj.core.api.InstanceOfAssertFactories.MAP;

/**
 * The two marks (build order step 39), on a real PostgreSQL: an agent marked as acting only through the gateway, and a
 * server marked trusted. Setting a mark waits for a second admin, in the same inbox as label loosenings, and changes
 * nothing until one approves; the admin who asked can't approve or decline it; approval checks it again and names
 * both admins. A mark is bound to the address it was asked for, so one for an agent that moved no longer counts, and
 * a waiting one goes stale. Taking a mark away is one admin's step, at once. The development setup marks the agents
 * its config pack hands work to, once per address, and never brings back one a person took away. Gateway profiles
 * make an agent's skills handovers, and a trusted server's agreeing words make its drafts sure. One tenant never sees
 * or changes another's.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true",
        "ws.gateway.intent.labels.dev-seed=true"})
class TrustMarksDbTest {

    private static final String REASON = "This agent is reached only through the gateway in this network.";
    private static final String NOTE = "Checked its network rules with the platform team.";

    private static final Map<String, String> SAVED = new LinkedHashMap<>();

    static {
        SAVED.put("alphavantage", "intent/packs/finance/alphavantage-tools.json");
        SAVED.put("broker", "capability/pin/broker-tools.json");
        SAVED.put("advisor", "capability/pin/card-advisor.json");
        SAVED.put("market-data", "capability/pin/card-market-data.json");
        SAVED.put("fundamentals", "capability/pin/card-fundamentals.json");
        SAVED.put("news", "capability/pin/card-news.json");
    }

    /** A server whose own words agree about its one tool: a read. */
    private static final String OPS = """
            {"tools": [
              {"name": "get_ticket", "description": "Returns a ticket.",
               "inputSchema": {"type": "object", "properties": {"ticket_id": {"type": "string"}},
                 "required": ["ticket_id"]}}
            ]}
            """;

    @Autowired
    private TrustMarks marks;
    @Autowired
    private SetupReviewService reviews;
    @Autowired
    private SetupService setup;
    @Autowired
    private DevSeed devSeed;
    @Autowired
    private GatewayOwnerFacts facts;
    @Autowired
    private IntentTrustMarkRepository markRows;
    @Autowired
    private IntentPendingChangeRepository changes;
    @Autowired
    private IntentLabelDraftRepository drafts;
    @Autowired
    private GatewayAgentRepository agents;
    @Autowired
    private AgentCapabilityProfileAssignmentRepository assignments;
    @Autowired
    private LabelStore store;
    @Autowired
    private CapabilitySnapshotStore snapshotStore;
    @Autowired
    private PlatformTransactionManager transactions;

    private long sequence;

    @Test
    void marksAnAgentOnlyWhenASecondAdminApprovesAndNamesBothAdmins() {
        String tenant = tenant();
        keep(tenant, "news", "e-news");
        keep(tenant, "advisor", "e-advisor");

        Review waits = marks.ask(tenant, " Gateway-Only ", " news ", REASON, "gw-admin", "sub-1", Instant.now());
        assertThat(waits.status()).isEqualTo(Status.WAITING);
        assertThat(waits.message()).isEqualTo(TrustMarks.WAITS_GATEWAY_ONLY);
        assertThat(waits.body()).extractingByKey("waiting").asInstanceOf(MAP).containsEntry("requestedBy", "gw-admin")
                .containsKey("id").containsKey("expiresAt");
        assertThat(waits.body()).extractingByKey("change").asInstanceOf(MAP)
                .containsEntry("kind", IntentPendingChangeEntity.MARK_GATEWAY_ONLY).containsEntry("draft", null)
                .containsEntry("status", "waiting").containsEntry("reason", REASON)
                .extractingByKey("summary").asInstanceOf(MAP)
                .containsEntry("title", "Mark the agent 'news' as acting only through the gateway")
                .containsEntry("secondAdminText", TrustMarks.WAITS_GATEWAY_ONLY);
        UUID changeId = waitingId(waits);
        IntentPendingChangeEntity c = changes.findById(changeId).orElseThrow();
        assertThat(c.getSubjectId()).isEqualTo(TrustMarks.subjectOf(IntentTrustMarkEntity.GATEWAY_ONLY, "A2A",
                "news"));
        assertThat(Duration.between(c.getRequestedAt(), c.getExpiresAt())).isEqualTo(Duration.ofDays(7));
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).as("nothing changes while it waits").isFalse();
        assertThat(markRows.findByWsTenantNameOrderBySetAtDesc(tenant)).isEmpty();
        assertThat(row(tenant, "agents", "news", "sub-1")).containsEntry("state", "waiting")
                .extractingByKey("waiting").asInstanceOf(MAP).containsEntry("mine", true)
                .containsEntry("requestedBy", "gw-admin");
        assertThat(row(tenant, "agents", "news", "sub-2")).extractingByKey("waiting").asInstanceOf(MAP)
                .containsEntry("mine", false);
        assertThat(row(tenant, "agents", "advisor", "sub-1")).containsEntry("state", "not-marked");

        // While it waits: no second ask, from the same admin or another one.
        assertThat(marks.ask(tenant, "gateway-only", "news", REASON, "gw-admin", "sub-1", Instant.now()).message())
                .isEqualTo(String.format(TrustMarks.MARK_WAITING, "agent", "gw-admin"));
        assertThat(marks.ask(tenant, "gateway-only", "news", REASON, "other", "sub-2", Instant.now()).status())
                .isEqualTo(Status.CONFLICT);

        // The admin who asked can't decide it.
        Review own = reviews.approveChange(tenant, changeId, null, "gw-admin", "sub-1", Instant.now());
        assertThat(own.status()).isEqualTo(Status.FORBIDDEN);
        assertThat(own.message()).isEqualTo(SetupReviewService.OWN_CHANGE);
        assertThat(reviews.declineChange(tenant, changeId, "Changed my mind about this one.", "gw-admin", "sub-1",
                Instant.now()).message()).isEqualTo(SetupReviewService.OWN_DECLINE);
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).isFalse();

        Review approved = reviews.approveChange(tenant, changeId, NOTE, "second-admin", "sub-2", Instant.now());
        assertThat(approved.status()).as(String.valueOf(approved.message())).isEqualTo(Status.DONE);
        assertThat(approved.body()).extractingByKey("mark").asInstanceOf(MAP)
                .containsEntry("kind", "gateway-only").containsEntry("owner", "news").containsEntry("status", "active")
                .containsEntry("requestedBy", "gw-admin").containsEntry("approvedBy", "second-admin")
                .containsEntry("note", NOTE).containsEntry("reason", REASON)
                .containsEntry("byDevelopmentSetup", false);
        assertThat(approved.body()).extractingByKey("change").asInstanceOf(MAP).containsEntry("status", "approved")
                .containsEntry("decidedBy", "second-admin").containsEntry("note", NOTE);
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).as("at once on this copy").isTrue();
        assertThat(marks.gatewayOnly(tenant, "A2A", "advisor")).isFalse();
        assertThat(marks.gatewayOnly(tenant, "MCP", "news")).as("only for the agent").isFalse();
        IntentTrustMarkEntity set = markRows.findByWsTenantNameAndStatus(tenant, IntentTrustMarkEntity.ACTIVE).get(0);
        assertThat(set.getEndpointS256()).isEqualTo("e-news");
        assertThat(set.getRequestedBySub()).isEqualTo("sub-1");
        assertThat(set.getApprovedBySub()).isEqualTo("sub-2");
        assertThat(set.getChangeId()).isEqualTo(changeId);
        assertThat(row(tenant, "agents", "news", "sub-1")).containsEntry("state", "marked")
                .containsEntry("waiting", null).extractingByKey("history").asInstanceOf(LIST).isEmpty();

        assertThat(marks.ask(tenant, "gateway-only", "news", REASON, "gw-admin", "sub-1", Instant.now()).message())
                .isEqualTo(TrustMarks.ALREADY_GATEWAY_ONLY);
        assertThat(reviews.approveChange(tenant, changeId, null, "third-admin", "sub-3", Instant.now()).message())
                .isEqualTo(SetupReviewService.notWaiting(IntentPendingChangeEntity.APPROVED));
        assertThat(list(tenant, "approved")).singleElement().satisfies(v -> assertThat(v)
                .containsEntry("kind", IntentPendingChangeEntity.MARK_GATEWAY_ONLY).containsEntry("draft", null));
    }

    @Test
    void refusesWhatCantBeMarkedAndChangesNothing() {
        String tenant = tenant();
        keep(tenant, "news", "e-news");
        keep(tenant, "broker", "e-broker");
        keep(tenant, "fundamentals", null); // kept, but where it is reached can't be told

        assertThat(marks.ask(tenant, "trusted", "news", REASON, "a", "sub-1", Instant.now()).message())
                .isEqualTo(TrustMarks.BAD_KIND);
        assertThat(marks.ask(tenant, null, "news", REASON, "a", "sub-1", Instant.now()).status())
                .isEqualTo(Status.BAD_REQUEST);
        for (String bad : new String[]{null, "", "too short", "x".repeat(501), "has a \u0000 in it here"}) {
            assertThat(marks.ask(tenant, "gateway-only", "news", bad, "a", "sub-1", Instant.now()).message())
                    .as(String.valueOf(bad)).isEqualTo(SetupReviewService.BAD_REASON);
        }
        assertThat(marks.ask(tenant, "gateway-only", "nobody", REASON, "a", "sub-1", Instant.now()).message())
                .isEqualTo(TrustMarks.NO_AGENT);
        assertThat(marks.ask(tenant, "gateway-only", null, REASON, "a", "sub-1", Instant.now()).status())
                .isEqualTo(Status.NOT_FOUND);
        assertThat(marks.ask(tenant, "gateway-only", "broker", REASON, "a", "sub-1", Instant.now()).message())
                .as("a server is never an agent").isEqualTo(TrustMarks.NO_AGENT);
        assertThat(marks.ask(tenant, "trusted-server", "news", REASON, "a", "sub-1", Instant.now()).message())
                .as("an agent is never a server").isEqualTo(TrustMarks.NO_SERVER);
        Review noAddress = marks.ask(tenant, "gateway-only", "fundamentals", REASON, "a", "sub-1", Instant.now());
        assertThat(noAddress.status()).isEqualTo(Status.CONFLICT);
        assertThat(noAddress.message()).isEqualTo(String.format(TrustMarks.NO_ADDRESS, "agent"));
        assertThat(row(tenant, "agents", "fundamentals", "sub-1")).containsEntry("addressKnown", false)
                .containsEntry("state", "not-marked");

        assertThat(changes.findByWsTenantNameOrderByRequestedAtDesc(tenant,
                org.springframework.data.domain.PageRequest.of(0, 10))).isEmpty();
        assertThat(markRows.findByWsTenantNameOrderBySetAtDesc(tenant)).isEmpty();
    }

    @Test
    void aMarkCountsOnlyAtTheAddressItWasSetForAndAWaitingOneGoesStaleWhenTheAgentMoves() {
        String tenant = tenant();
        keep(tenant, "news", "e-news");
        keep(tenant, "advisor", "e-advisor");

        // Asked, then the agent moved before a second admin decided: nothing is set, and the admin is told why.
        UUID moved = waitingId(marks.ask(tenant, "gateway-only", "news", REASON, "gw-admin", "sub-1", Instant.now()));
        keep(tenant, "news", "e-news-2");
        Review stale = reviews.approveChange(tenant, moved, null, "second-admin", "sub-2", Instant.now());
        assertThat(stale.status()).isEqualTo(Status.CONFLICT);
        assertThat(stale.message()).isEqualTo(String.format(SetupReviewService.STALE_NOW,
                String.format(TrustMarks.MOVED, "agent"), "the Agents page"));
        assertThat(changes.findById(moved).orElseThrow().getStatus()).isEqualTo(IntentPendingChangeEntity.STALE);
        assertThat(markRows.findByWsTenantNameOrderBySetAtDesc(tenant)).isEmpty();

        // The inbox settles one that moved while nobody looked.
        UUID other = waitingId(marks.ask(tenant, "gateway-only", "advisor", REASON, "gw-admin", "sub-1",
                Instant.now()));
        keep(tenant, "advisor", "e-advisor-2");
        assertThat(list(tenant, "stale")).filteredOn(v -> v.get("id").equals(other.toString())).singleElement()
                .satisfies(v -> assertThat(v).containsEntry("note", String.format(TrustMarks.MOVED, "agent")));

        // Marked at the address it has now; then it moves: the mark no longer counts, and the list says so.
        UUID asked = waitingId(marks.ask(tenant, "gateway-only", "news", REASON, "gw-admin", "sub-1", Instant.now()));
        assertThat(reviews.approveChange(tenant, asked, null, "second-admin", "sub-2", Instant.now()).status())
                .isEqualTo(Status.DONE);
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).isTrue();
        keep(tenant, "news", "e-news-3");
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).as("an agent that moved isn't marked there").isFalse();
        assertThat(row(tenant, "agents", "news", "sub-1")).containsEntry("state", "marked-elsewhere");

        // Two admins mark it again where it is now: the old mark is taken away, with why.
        UUID again = waitingId(marks.ask(tenant, "gateway-only", "news", REASON, "gw-admin", "sub-1", Instant.now()));
        assertThat(reviews.approveChange(tenant, again, null, "second-admin", "sub-2", Instant.now()).status())
                .isEqualTo(Status.DONE);
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).isTrue();
        List<IntentTrustMarkEntity> all = markRows.findByWsTenantNameAndKindAndProtocolAndOwnerNameOrderBySetAtDesc(
                tenant, IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "news");
        assertThat(all).hasSize(2);
        assertThat(all).filteredOn(m -> m.getStatus().equals(IntentTrustMarkEntity.ACTIVE)).singleElement()
                .satisfies(m -> assertThat(m.getEndpointS256()).isEqualTo("e-news-3"));
        assertThat(all).filteredOn(m -> m.getStatus().equals(IntentTrustMarkEntity.REMOVED)).singleElement()
                .satisfies(m -> {
                    assertThat(m.getEndpointS256()).isEqualTo("e-news-2");
                    assertThat(m.getRemovedReason()).isEqualTo(TrustMarks.SET_AGAIN);
                    assertThat(m.getRemovedBy()).isEqualTo("second-admin");
                });
        assertThat(row(tenant, "agents", "news", "sub-1")).containsEntry("state", "marked")
                .extractingByKey("history").asInstanceOf(LIST).hasSize(1);

        // Moving back doesn't bring the old mark back: it was taken away.
        keep(tenant, "news", "e-news-2");
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).isFalse();
    }

    @Test
    void oneAdminTakesAMarkAwayAtOnceAndItStaysAway() {
        String tenant = tenant();
        keep(tenant, "news", "e-news");
        UUID asked = waitingId(marks.ask(tenant, "gateway-only", "news", REASON, "gw-admin", "sub-1", Instant.now()));
        reviews.approveChange(tenant, asked, null, "second-admin", "sub-2", Instant.now());
        UUID id = markRows.findByWsTenantNameAndStatus(tenant, IntentTrustMarkEntity.ACTIVE).get(0).getId();

        assertThat(marks.remove(tenant, id, "has a \u0000 in it", "gw-admin", "sub-1", Instant.now()).message())
                .isEqualTo(TrustMarks.BAD_REMOVE_REASON);
        assertThat(marks.remove(tenant, id, "x".repeat(501), "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(Status.BAD_REQUEST);
        assertThat(marks.remove(tenant(), id, null, "x", "sub-x", Instant.now()).message())
                .as("another tenant's mark").isEqualTo(TrustMarks.NO_SUCH_MARK);
        assertThat(marks.remove(tenant, UUID.randomUUID(), null, "x", "sub-x", Instant.now()).status())
                .isEqualTo(Status.NOT_FOUND);
        assertThat(marks.remove(tenant, null, null, "x", "sub-x", Instant.now()).status())
                .isEqualTo(Status.NOT_FOUND);
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).isTrue();

        // Any admin, the one who asked included, with or without a reason.
        Review removed = marks.remove(tenant, id, "  The agent got a direct route.  ", "gw-admin", "sub-1",
                Instant.now());
        assertThat(removed.status()).isEqualTo(Status.DONE);
        assertThat(removed.body()).extractingByKey("mark").asInstanceOf(MAP).containsEntry("status", "removed")
                .containsEntry("removedBy", "gw-admin").containsEntry("removedReason", "The agent got a direct route.");
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).as("at once on this copy").isFalse();
        assertThat(marks.remove(tenant, id, null, "gw-admin", "sub-1", Instant.now()).message())
                .isEqualTo(TrustMarks.NOT_ACTIVE);
        assertThat(row(tenant, "agents", "news", "sub-1")).containsEntry("state", "not-marked")
                .containsEntry("mark", null).extractingByKey("history").asInstanceOf(LIST).singleElement()
                .asInstanceOf(MAP).containsEntry("status", "removed");
        IntentTrustMarkEntity row = markRows.findById(id).orElseThrow();
        assertThat(row.getActiveSlot()).isNull();
        assertThat(row.getRemovedBySub()).isEqualTo("sub-1");

        // It can be asked for again, and then waits for a second admin like the first time.
        assertThat(marks.ask(tenant, "gateway-only", "news", REASON, "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(Status.WAITING);
    }

    @Test
    void aWaitingMarkCanBeDeclinedWithdrawnOrLeftToExpire() {
        String tenant = tenant();
        keep(tenant, "news", "e-news");

        UUID declined = waitingId(marks.ask(tenant, "gateway-only", "news", REASON, "gw-admin", "sub-1",
                Instant.now()));
        assertThat(reviews.declineChange(tenant, declined, "short", "second-admin", "sub-2", Instant.now())
                .status()).isEqualTo(Status.BAD_REQUEST);
        Review no = reviews.declineChange(tenant, declined, "Not without the network team's word.", "second-admin",
                "sub-2", Instant.now());
        assertThat(no.status()).isEqualTo(Status.DONE);
        assertThat(no.body()).extractingByKey("change").asInstanceOf(MAP).containsEntry("status", "declined")
                .containsEntry("note", "Not without the network team's word.");
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).isFalse();
        assertThat(row(tenant, "agents", "news", "sub-1")).containsEntry("state", "not-marked");

        UUID withdrawn = waitingId(marks.ask(tenant, "gateway-only", "news", REASON, "gw-admin", "sub-1",
                Instant.now()));
        assertThat(reviews.withdrawChange(tenant, withdrawn, "second-admin", "sub-2", Instant.now()).message())
                .isEqualTo(SetupReviewService.NOT_YOURS);
        assertThat(reviews.withdrawChange(tenant, withdrawn, "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(Status.DONE);
        assertThat(changes.findById(withdrawn).orElseThrow().getStatus())
                .isEqualTo(IntentPendingChangeEntity.WITHDRAWN);

        // Asked eight days ago and never decided: it expired, and nothing was set.
        Instant then = Instant.now().minus(Duration.ofDays(8));
        UUID late = waitingId(marks.ask(tenant, "gateway-only", "news", REASON, "gw-admin", "sub-1", then));
        assertThat(row(tenant, "agents", "news", "sub-1")).as("past its time, it no longer shows as waiting")
                .containsEntry("state", "not-marked");
        assertThat(reviews.approveChange(tenant, late, null, "second-admin", "sub-2", Instant.now()).message())
                .isEqualTo(SetupReviewService.EXPIRED_NOW);
        assertThat(changes.findById(late).orElseThrow().getStatus()).isEqualTo(IntentPendingChangeEntity.EXPIRED);
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).isFalse();
        assertThat(markRows.findByWsTenantNameOrderBySetAtDesc(tenant)).isEmpty();
    }

    @Test
    void twoAdminsApprovingAtOnceSetOneMark() throws Exception {
        String tenant = tenant();
        keep(tenant, "news", "e-news");
        UUID id = waitingId(marks.ask(tenant, "gateway-only", "news", REASON, "gw-admin", "sub-1", Instant.now()));
        CountDownLatch go = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            List<Future<Review>> both = new ArrayList<>();
            for (String who : List.of("second-admin", "third-admin")) {
                both.add(pool.submit(() -> {
                    go.await();
                    return reviews.approveChange(tenant, id, null, who, "sub-" + who, Instant.now());
                }));
            }
            go.countDown();
            List<Status> statuses = new ArrayList<>();
            for (Future<Review> f : both) {
                statuses.add(f.get(30, TimeUnit.SECONDS).status());
            }
            assertThat(statuses).containsExactlyInAnyOrder(Status.DONE, Status.CONFLICT);
        } finally {
            pool.shutdownNow();
        }
        assertThat(markRows.findByWsTenantNameAndStatus(tenant, IntentTrustMarkEntity.ACTIVE)).hasSize(1);
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).isTrue();
    }

    @Test
    void theDevelopmentSetupMarksThePacksHandoversOncePerAddressAndKeepsAPersonsRemoval() {
        String tenant = tenant();
        keepFinance(tenant);
        DevSeed.Result first = devSeed.seed(tenant);
        assertThat(first.marked()).as("advisor, fundamentals, market-data and news").isEqualTo(4);
        for (String agent : List.of("advisor", "fundamentals", "market-data", "news")) {
            assertThat(marks.gatewayOnly(tenant, "A2A", agent)).as(agent).isTrue();
        }
        assertThat(row(tenant, "agents", "news", "sub-1")).extractingByKey("mark").asInstanceOf(MAP)
                .containsEntry("byDevelopmentSetup", true).containsEntry("requestedBy", DevSeed.ACTOR)
                .containsEntry("approvedBy", DevSeed.ACTOR)
                .containsEntry("reason", String.format(DevSeed.MARK_REASON,
                        LabelPack.load(LabelPack.FINANCE).displayName()));
        assertThat(row(tenant, "servers", "broker", "sub-1")).as("servers are never marked by the setup")
                .containsEntry("state", "not-marked");
        assertThat(devSeed.seed(tenant).marked()).as("once per address").isZero();

        // A person takes one away: the setup never brings it back at that address.
        UUID news = markRows.findByWsTenantNameAndStatus(tenant, IntentTrustMarkEntity.ACTIVE).stream()
                .filter(m -> m.getOwnerName().equals("news")).findFirst().orElseThrow().getId();
        assertThat(marks.remove(tenant, news, "Reached directly too.", "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(Status.DONE);
        assertThat(devSeed.seed(tenant).marked()).isZero();
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).isFalse();

        // An agent that moved is marked again at its new address, and its old mark is taken away.
        keep(tenant, "advisor", "e-advisor-2");
        assertThat(marks.gatewayOnly(tenant, "A2A", "advisor")).isFalse();
        assertThat(devSeed.seed(tenant).marked()).isEqualTo(1);
        assertThat(marks.gatewayOnly(tenant, "A2A", "advisor")).isTrue();
        assertThat(markRows.findByWsTenantNameAndKindAndProtocolAndOwnerNameOrderBySetAtDesc(tenant,
                IntentTrustMarkEntity.GATEWAY_ONLY, "A2A", "advisor")).extracting(IntentTrustMarkEntity::getStatus)
                .containsExactly(IntentTrustMarkEntity.ACTIVE, IntentTrustMarkEntity.REMOVED);

        // A mark a person asked for that the setup set meanwhile: the second admin is told, and nothing is doubled.
        String other = tenant();
        keepFinance(other);
        UUID asked = waitingId(marks.ask(other, "gateway-only", "news", REASON, "gw-admin", "sub-1", Instant.now()));
        devSeed.seed(other);
        Review meanwhile = reviews.approveChange(other, asked, null, "second-admin", "sub-2", Instant.now());
        assertThat(meanwhile.message()).isEqualTo(String.format(SetupReviewService.STALE_NOW,
                TrustMarks.MARKED_MEANWHILE, "the Agents page"));
        assertThat(markRows.findByWsTenantNameAndStatus(other, IntentTrustMarkEntity.ACTIVE)).hasSize(4);
    }

    @Test
    void anAgentWithAGatewayProfileHasItsSkillsDraftedAsSureHandovers() {
        String tenant = tenant();
        keep(tenant, "news", "e-news");
        keep(tenant, "advisor", "e-advisor");
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity before = draft(tenant, "news", "sentiment");
        assertThat(before.getEffect()).as("the config pack says so").isEqualTo("HANDOVER");
        assertThat(before.getConfidence()).as("its own words say it reads, and nothing here says otherwise")
                .isEqualTo("LOW");
        assertThat(before.getQuestionCount()).isPositive();
        assertThat(facts.handsOver(tenant, "news")).isFalse();

        GatewayAgentEntity agent = agents.saveAndFlush(GatewayAgentEntity.builder().wsTenantName(tenant)
                .agentName("news").speaksA2a(true).build());
        assertThat(facts.handsOver(tenant, "news")).as("known, but no profile").isFalse();
        assignments.saveAndFlush(AgentCapabilityProfileAssignment.builder().wsTenantName(tenant).agentId(agent.getId())
                .profileId(UUID.randomUUID()).build());
        assertThat(facts.handsOver(tenant, "news")).isTrue();
        assertThat(facts.handsOver(tenant, "advisor")).isFalse();
        assertThat(facts.handsOver(tenant(), "news")).as("another tenant's agent of that name").isFalse();
        assertThat(facts.handsOver(null, "news")).isFalse();
        assertThat(row(tenant, "agents", "news", "sub-1")).containsEntry("handsOver", true);
        assertThat(row(tenant, "agents", "advisor", "sub-1")).containsEntry("handsOver", false);

        setup.reconcile(tenant, "A2A", "news", Instant.now());
        IntentLabelDraftEntity after = draft(tenant, "news", "sentiment");
        assertThat(after.getId()).as("written again").isNotEqualTo(before.getId());
        assertThat(after.getEffect()).isEqualTo("HANDOVER");
        assertThat(after.getConfidence()).isEqualTo("HIGH");
        assertThat(after.getRiskTier()).isEqualTo("MEDIUM");
        assertThat(after.getQuestionCount()).isZero();
        assertThat(after.getEvidenceJson()).contains("PROFILE");
        assertThat(setup.reconcile(tenant, "A2A", "news", Instant.now()).drafted()).as("then kept").isZero();

        // Sure as it is, work handed to another agent is never approved together with others, and the admin is told so.
        assertThat(SetupReviewService.bulkCandidate(after)).isFalse();
        Review many = reviews.approveMany(tenant, List.of(after.getId()), null, "gw-admin", "sub-1", Instant.now());
        assertThat(many.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(many.body()).containsEntry("approved", 0).containsEntry("skipped", 1);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> results = (List<Map<String, Object>>) many.body().get("results");
        assertThat(results).singleElement().satisfies(m -> assertThat(m).containsEntry("approved", false)
                .containsEntry("why", "Work handed to another agent is never approved together with others. Review it "
                        + "on its own."));
        assertThat(draft(tenant, "news", "sentiment").getStatus()).isEqualTo(IntentLabelDraftEntity.OPEN);
    }

    @Test
    void aTrustedServersAgreeingWordsMakeItsDraftsSureUntilTheMarkIsTakenAway() {
        String tenant = tenant();
        keepServer(tenant, "ops", OPS, "e-ops");
        setup.reconcile(tenant, null, null, Instant.now());
        assertThat(draft(tenant, "ops", "get_ticket").getConfidence()).isEqualTo("MEDIUM");
        assertThat(facts.trusted(tenant, "ops", "e-ops")).isFalse();

        Review waits = marks.ask(tenant, "trusted-server", "ops", "Our own server; its tool list is reviewed in CI.",
                "gw-admin", "sub-1", Instant.now());
        assertThat(waits.message()).isEqualTo(TrustMarks.WAITS_TRUSTED);
        assertThat(waits.body()).extractingByKey("change").asInstanceOf(MAP)
                .containsEntry("kind", IntentPendingChangeEntity.MARK_TRUSTED_SERVER)
                .extractingByKey("summary").asInstanceOf(MAP).containsEntry("title", "Mark the server 'ops' as trusted");
        assertThat(reviews.approveChange(tenant, waitingId(waits), null, "second-admin", "sub-2", Instant.now())
                .status()).isEqualTo(Status.DONE);
        assertThat(facts.trusted(tenant, "ops", "e-ops")).isTrue();
        assertThat(facts.trusted(tenant, "ops", "e-elsewhere")).as("only at its address").isFalse();
        assertThat(facts.trusted(tenant(), "ops", "e-ops")).isFalse();
        assertThat(marks.gatewayOnly(tenant, "MCP", "ops")).as("trusted isn't acting only through the gateway")
                .isFalse();
        assertThat(row(tenant, "servers", "ops", "sub-1")).containsEntry("state", "marked");

        // The approval asks the drafter to write the server's drafts again, in the background.
        assertThat(eventually(() -> draft(tenant, "ops", "get_ticket").getConfidence(), "HIGH")).isEqualTo("HIGH");
        assertThat(draft(tenant, "ops", "get_ticket").getEvidenceJson()).contains("TRUST");

        UUID id = markRows.findByWsTenantNameAndStatus(tenant, IntentTrustMarkEntity.ACTIVE).get(0).getId();
        assertThat(marks.remove(tenant, id, null, "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(Status.DONE);
        assertThat(facts.trusted(tenant, "ops", "e-ops")).isFalse();
        assertThat(eventually(() -> draft(tenant, "ops", "get_ticket").getConfidence(), "MEDIUM")).isEqualTo("MEDIUM");
    }

    @Test
    void oneTenantNeverSeesOrDecidesAnothersMarks() {
        String tenant = tenant();
        String other = tenant();
        keep(tenant, "news", "e-news");
        keep(other, "advisor", "e-advisor");
        UUID asked = waitingId(marks.ask(tenant, "gateway-only", "news", REASON, "gw-admin", "sub-1", Instant.now()));

        assertThat(marks.ask(other, "gateway-only", "news", REASON, "x", "sub-x", Instant.now()).message())
                .isEqualTo(TrustMarks.NO_AGENT);
        assertThat(reviews.approveChange(other, asked, null, "x", "sub-x", Instant.now()).status())
                .isEqualTo(Status.NOT_FOUND);
        assertThat(reviews.declineChange(other, asked, "Not mine to decide here.", "x", "sub-x", Instant.now())
                .status()).isEqualTo(Status.NOT_FOUND);
        assertThat(reviews.withdrawChange(other, asked, "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(Status.NOT_FOUND);
        Map<String, Object> otherList = marks.list(other, "sub-x", Instant.now()).body();
        assertThat(otherList).extractingByKey("agents").asInstanceOf(LIST).singleElement().asInstanceOf(MAP)
                .containsEntry("owner", "advisor").containsEntry("state", "not-marked");

        assertThat(reviews.approveChange(tenant, asked, null, "second-admin", "sub-2", Instant.now()).status())
                .isEqualTo(Status.DONE);
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).isTrue();
        assertThat(marks.gatewayOnly(other, "A2A", "news")).isFalse();
        UUID id = markRows.findByWsTenantNameAndStatus(tenant, IntentTrustMarkEntity.ACTIVE).get(0).getId();
        assertThat(marks.remove(other, id, null, "x", "sub-x", Instant.now()).status()).isEqualTo(Status.NOT_FOUND);
        assertThat(marks.gatewayOnly(tenant, "A2A", "news")).isTrue();
    }

    // ── Helpers ────────────────────────────────────────────────────────────────────────────────────────

    private static UUID waitingId(Review r) {
        assertThat(r.status()).as(String.valueOf(r.message())).isEqualTo(Status.WAITING);
        return UUID.fromString((String) ((Map<?, ?>) r.body().get("waiting")).get("id"));
    }

    /** One agent's or server's row in the marks list, as the admin {@code actorSub} sees it. */
    @SuppressWarnings("unchecked")
    private Map<String, Object> row(String tenant, String group, String owner, String actorSub) {
        Review r = marks.list(tenant, actorSub, Instant.now());
        assertThat(r.status()).isEqualTo(Status.DONE);
        assertThat(r.body()).containsEntry("waitDays", 7);
        return ((List<Map<String, Object>>) r.body().get(group)).stream().filter(m -> owner.equals(m.get("owner")))
                .findFirst().orElseThrow();
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> list(String tenant, String status) {
        Review r = reviews.changes(tenant, status, "sub-1", Instant.now());
        assertThat(r.status()).isEqualTo(Status.DONE);
        return (List<Map<String, Object>>) r.body().get("changes");
    }

    private IntentLabelDraftEntity draft(String tenant, String owner, String key) {
        return drafts.findByWsTenantNameAndStatus(tenant, IntentLabelDraftEntity.OPEN).stream()
                .filter(d -> d.getOwnerName().equals(owner) && d.getUpstreamKey().equals(key)).findFirst()
                .orElseThrow();
    }

    /** What {@code read} gives once it gives {@code expected}, or what it gave last after 20 seconds. */
    private static String eventually(Supplier<String> read, String expected) {
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        String last = null;
        while (System.nanoTime() < until) {
            try {
                last = read.get();
            } catch (RuntimeException e) {
                last = null; // the draft is being written again
            }
            if (expected.equals(last)) {
                return last;
            }
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return last;
            }
        }
        return last;
    }

    private static String tenant() {
        return "marks-db-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static String read(String path) {
        try (InputStream in = new ClassPathResource(path).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private void keepFinance(String tenant) {
        for (String owner : SAVED.keySet()) {
            keep(tenant, owner, "e-" + owner);
        }
    }

    /** Keeps what a finance agent or server declares, reached at {@code endpoint} (unknown when null). */
    private void keep(String tenant, String owner, String endpoint) {
        String path = SAVED.get(owner);
        boolean a2a = path.contains("card-");
        if (!a2a) {
            keepServer(tenant, owner, read(path), endpoint);
            return;
        }
        List<DeclaredCapability> items = OfflinePins.pinsOf(owner, read(path)).items();
        Map<String, ListingOutcome> outcomes = new LinkedHashMap<>();
        outcomes.put("CARD", ListingOutcome.completed(1));
        outcomes.put("SKILL", ListingOutcome.completed((int) items.stream().filter(i -> "SKILL".equals(i.kind()))
                .count()));
        apply(new CapabilitySyncEvent(tenant, "A2A", owner, null, CapabilitySyncEvent.Trigger.CONNECT, ++sequence,
                Instant.now(), outcomes, items, List.of(), List.of(), endpoint,
                endpoint == null ? null : "https://" + endpoint + ".example", null, null, null));
    }

    private void keepServer(String tenant, String owner, String saved, String endpoint) {
        List<DeclaredCapability> items = OfflinePins.pinsOf(owner, saved).items();
        Map<String, ListingOutcome> outcomes = new LinkedHashMap<>();
        outcomes.put("TOOL", ListingOutcome.completed(items.size()));
        apply(new CapabilitySyncEvent(tenant, "MCP", owner, null, CapabilitySyncEvent.Trigger.CONNECT, ++sequence,
                Instant.now(), outcomes, items, List.of(), List.of(), endpoint,
                endpoint == null ? null : "https://" + endpoint + ".example", "2025-06-18", null, null));
    }

    private void apply(CapabilitySyncEvent event) {
        new TransactionTemplate(transactions, new DefaultTransactionDefinition(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW)).executeWithoutResult(s ->
                snapshotStore.apply(event, Instant.now()));
        // What the gateway's change event does first, without the setup and check that follow it.
        store.onDeclarationsChanged(new CapabilitySnapshotChangedEvent(event.tenant(), event.protocol(),
                event.owner(), UUID.randomUUID(), 1));
    }
}
